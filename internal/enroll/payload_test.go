package enroll

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// shortStall shortens payloadStall for one test.
func shortStall(t *testing.T, d time.Duration) {
	t.Helper()
	old := payloadStall
	payloadStall = d
	t.Cleanup(func() { payloadStall = old })
}

// TestPayloadOutlastsTheClientTimeout is issue #69: a payload that keeps
// arriving must finish even when it takes longer than the client's
// Timeout. The body here takes about 400ms against a 100ms Timeout.
func TestPayloadOutlastsTheClientTimeout(t *testing.T) {
	shortStall(t, 300*time.Millisecond)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 8 {
			_, _ = w.Write([]byte("chunk"))
			w.(http.Flusher).Flush()
			time.Sleep(50 * time.Millisecond)
		}
	}))
	defer srv.Close()

	c := newClient(srv.URL, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test server
	c.HTTP.Timeout = 100 * time.Millisecond
	var got bytes.Buffer
	if err := c.Payload(context.Background(), "snapin", 1, &got); err != nil {
		t.Fatalf("Payload: %v", err)
	}
	if want := strings.Repeat("chunk", 8); got.String() != want {
		t.Fatalf("got %q, want %q", got.String(), want)
	}
	if c.HTTP.Timeout != 100*time.Millisecond {
		t.Errorf("Payload changed the shared client's Timeout to %s", c.HTTP.Timeout)
	}
}

// stallMessage is the message Payload gives when srv stalls for 100ms.
func stallMessage(capability string, srv *httptest.Server) string {
	return capability + " payload: the FOG server at " + strings.TrimPrefix(srv.URL, "https://") +
		" sent no data for 100ms. Check the network between this machine and the server, and the server's load."
}

// slowWriter sleeps for delay on every write, as a disk or antivirus can. The
// buffer is a named field, not embedded: an embedded bytes.Buffer brings
// ReadFrom, and io.Copy would then skip Write and the delay.
type slowWriter struct {
	buf   bytes.Buffer
	delay time.Duration
}

func (s *slowWriter) Write(p []byte) (int, error) {
	time.Sleep(s.delay)
	return s.buf.Write(p)
}

// TestPayloadDoesNotBlameTheServerForASlowWriter: time the writer takes
// is not a server stall. Each write here takes longer than the limit. The
// limit is 10 times the gap between chunks, so a busy CI runner has room.
func TestPayloadDoesNotBlameTheServerForASlowWriter(t *testing.T) {
	shortStall(t, 200*time.Millisecond)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The gap makes each chunk its own read, so a write sits between
		// two reads.
		for range 3 {
			_, _ = w.Write([]byte("chunk"))
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	}))
	defer srv.Close()

	c := newClient(srv.URL, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test server
	w := &slowWriter{delay: 400 * time.Millisecond}
	if err := c.Payload(context.Background(), "snapin", 1, w); err != nil {
		t.Fatalf("Payload: %v", err)
	}
	if want := strings.Repeat("chunk", 3); w.buf.String() != want {
		t.Fatalf("got %q, want %q", w.buf.String(), want)
	}
}

// TestPayloadGivesUpOnAStalledServer: a server that stops sending in the
// middle of the body still fails, and the message names what to check.
func TestPayloadGivesUpOnAStalledServer(t *testing.T) {
	shortStall(t, 100*time.Millisecond)
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("start"))
		w.(http.Flusher).Flush()
		<-release
	}))
	defer srv.Close()
	defer close(release)

	c := newClient(srv.URL, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test server
	start := time.Now()
	err := c.Payload(context.Background(), "snapin", 1, &bytes.Buffer{})
	want := stallMessage("snapin", srv)
	if err == nil || err.Error() != want {
		t.Fatalf("got  %v\nwant %s", err, want)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("gave up after %s, want about 100ms", took)
	}
}

// TestPayloadGivesUpWhenNoHeadersArrive: the stall limit also covers the
// wait for the response headers, now that the client Timeout does not.
func TestPayloadGivesUpWhenNoHeadersArrive(t *testing.T) {
	shortStall(t, 100*time.Millisecond)
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer close(release)

	c := newClient(srv.URL, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test server
	err := c.Payload(context.Background(), "update", 1, &bytes.Buffer{})
	want := stallMessage("update", srv)
	if err == nil || err.Error() != want {
		t.Fatalf("got  %v\nwant %s", err, want)
	}
}
