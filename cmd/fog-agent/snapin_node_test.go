//go:build linux || darwin

package main

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/FOGProject/fog-agent/internal/provider/snapin"
)

const (
	nodeGood = "#!/bin/sh\n:\n"
	// nodeBad starts with nodeGood and is longer. The hash covers the bytes
	// fetched, not the file, so a work file that is not truncated between
	// fetchers keeps the tail "exit 9", and the snapin runs with exit 9.
	nodeBad = "#!/bin/sh\n:\nexit 9\n"
	nodeTok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// nodeRig is one storage node and one main server, each counting its calls.
type nodeRig struct {
	node                 *httptest.Server
	nodeCalls, mainCalls atomic.Int32
	auth                 atomic.Value // the Authorization header of the last node call
	clientCerts          atomic.Int32 // client certificates the node saw
	out                  sayer        // what the agent logged
}

func pinOf(srv *httptest.Server) string {
	sum := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func newRig(t *testing.T, nodeHandler func(w http.ResponseWriter, r *http.Request)) *nodeRig {
	t.Helper()
	rig := &nodeRig{}
	rig.node = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rig.nodeCalls.Add(1)
		rig.auth.Store(r.Header.Get("Authorization"))
		rig.clientCerts.Add(int32(len(r.TLS.PeerCertificates)))
		nodeHandler(w, r)
	}))
	// Ask for a client certificate, so a test can see whether one is offered.
	rig.node.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	rig.node.StartTLS()
	t.Cleanup(rig.node.Close)
	return rig
}

// run drives snapin.Run through the real fetcher list. mainBody is what the
// main server sends, or "" for a main server that fails.
func (rig *nodeRig) run(t *testing.T, src *snapin.Source, mainBody string) snapin.Result {
	t.Helper()
	sum := sha512.Sum512([]byte(nodeGood))
	task := snapin.Task{ID: 7, Name: "n", File: "x.sh", SHA512: hex.EncodeToString(sum[:]), Source: src}
	fallback := func(_ context.Context, w io.Writer) error {
		rig.mainCalls.Add(1)
		if mainBody == "" {
			return io.ErrUnexpectedEOF
		}
		_, err := io.WriteString(w, mainBody)
		return err
	}
	return snapin.Run(context.Background(), task, t.TempDir(), snapinFetchers(task, fallback, &rig.out)...)
}

func serveBody(body string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }
}

func (rig *nodeRig) source(pin string) *snapin.Source {
	return &snapin.Source{URL: rig.node.URL + "/fog/service/content.php?kind=snapin&task=7", Pin: pin, Token: nodeTok}
}

func TestSnapinNodeUsedWhenPinAndHashMatch(t *testing.T) {
	rig := newRig(t, serveBody(nodeGood))
	r := rig.run(t, rig.source(pinOf(rig.node)), nodeGood)
	if !r.Fetched || r.Status != snapin.StatusRan || r.ExitCode != 0 {
		t.Fatalf("got %+v", r)
	}
	if rig.nodeCalls.Load() != 1 || rig.mainCalls.Load() != 0 {
		t.Errorf("node calls %d, main calls %d; want 1 and 0", rig.nodeCalls.Load(), rig.mainCalls.Load())
	}
}

func TestSnapinNodeSendsBearerTokenAndNoClientCertificate(t *testing.T) {
	rig := newRig(t, serveBody(nodeGood))
	rig.run(t, rig.source(pinOf(rig.node)), nodeGood)
	if got := rig.auth.Load(); got != "Bearer "+nodeTok {
		t.Errorf("Authorization %q", got)
	}
	if rig.clientCerts.Load() != 0 {
		t.Errorf("the node saw %d client certificates", rig.clientCerts.Load())
	}
}

func TestSnapinNodePinMismatchFallsBack(t *testing.T) {
	rig := newRig(t, serveBody(nodeGood))
	other := sha256.Sum256([]byte("another key"))
	r := rig.run(t, rig.source(base64.StdEncoding.EncodeToString(other[:])), nodeGood)
	if !r.Fetched || r.Status != snapin.StatusRan || rig.mainCalls.Load() != 1 {
		t.Fatalf("got %+v, main calls %d", r, rig.mainCalls.Load())
	}
	if rig.nodeCalls.Load() != 0 {
		t.Errorf("the node answered %d requests despite the pin mismatch", rig.nodeCalls.Load())
	}
}

func TestSnapinNodeErrorsFallBack(t *testing.T) {
	cases := map[string]struct {
		handler func(http.ResponseWriter, *http.Request)
		logged  string
	}{
		"503": {func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "busy", http.StatusServiceUnavailable) },
			"storage node fetch failed"},
		// The redirect target serves the right file, so a client that
		// follows redirects would succeed on the node and skip the main
		// server.
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/elsewhere" {
				_, _ = io.WriteString(w, nodeGood)
				return
			}
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		}, "storage node fetch failed"},
		"wrong hash": {serveBody(nodeBad), "node copy hash mismatch"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rig := newRig(t, c.handler)
			r := rig.run(t, rig.source(pinOf(rig.node)), nodeGood)
			if !r.Fetched || r.Status != snapin.StatusRan || r.ExitCode != 0 || rig.mainCalls.Load() != 1 {
				t.Fatalf("got %+v, main calls %d", r, rig.mainCalls.Load())
			}
			if rig.nodeCalls.Load() != 1 {
				t.Errorf("node calls %d, want 1 (a followed redirect makes 2)", rig.nodeCalls.Load())
			}
			if !strings.Contains(rig.out.last, c.logged) || strings.Contains(rig.out.last, nodeTok) {
				t.Errorf("log line %q, want %q and no token", rig.out.last, c.logged)
			}
		})
	}
}

func TestSnapinNodeHTTPURLIsNeverDialed(t *testing.T) {
	rig := newRig(t, serveBody(nodeGood))
	src := rig.source(pinOf(rig.node))
	src.URL = strings.Replace(src.URL, "https://", "http://", 1)
	r := rig.run(t, src, nodeGood)
	if !r.Fetched || r.Status != snapin.StatusRan || rig.mainCalls.Load() != 1 {
		t.Fatalf("got %+v", r)
	}
	if rig.nodeCalls.Load() != 0 {
		t.Errorf("the node was dialed %d times", rig.nodeCalls.Load())
	}
}

func TestSnapinNodeAndMainWrongHashIsAMismatch(t *testing.T) {
	rig := newRig(t, serveBody(nodeBad))
	r := rig.run(t, rig.source(pinOf(rig.node)), nodeBad)
	if !r.Fetched || r.Status != snapin.StatusHashMismatch {
		t.Fatalf("got %+v", r)
	}
}

func TestSnapinNoSourceCallsOnlyMain(t *testing.T) {
	rig := newRig(t, serveBody(nodeGood))
	r := rig.run(t, nil, nodeGood)
	if !r.Fetched || r.Status != snapin.StatusRan || rig.nodeCalls.Load() != 0 || rig.mainCalls.Load() != 1 {
		t.Fatalf("got %+v, node %d main %d", r, rig.nodeCalls.Load(), rig.mainCalls.Load())
	}
}

func TestSnapinBothFetchesFailLeavesTheTaskOpen(t *testing.T) {
	rig := newRig(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusServiceUnavailable) })
	r := rig.run(t, rig.source(pinOf(rig.node)), "")
	if r.Fetched {
		t.Fatalf("got %+v, want Fetched=false", r)
	}
}

func TestSnapinNodeLogLineHasNoToken(t *testing.T) {
	rig := newRig(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusServiceUnavailable) })
	out := &sayer{}
	task := snapin.Task{ID: 7, Name: "n", Source: rig.source(pinOf(rig.node))}
	f := snapinFetchers(task, nil, out)[0]
	if err := f(context.Background(), io.Discard); err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(out.last, nodeTok) || !strings.Contains(out.last, "storage node fetch failed") {
		t.Errorf("log line %q", out.last)
	}
}
