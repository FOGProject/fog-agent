package enroll

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/FOGProject/fog-agent/internal/identity"
	"github.com/FOGProject/fog-agent/internal/identity/smbios"
)

// The client a selected profile really uses, built by OpenProfile(...).Client()
// with no hand-set VerifyConnection, must refuse a peer whose SPKI is not the
// profile's before any client certificate is sent.
func TestOpenedProfileClientPinsSPKIBeforeSendingCertificate(t *testing.T) {
	for name, version := range map[string]uint16{"TLS12": tls.VersionTLS12, "TLS13": tls.VersionTLS13} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			ca := testProfileCA(t)
			a := ca.leaf(t, testProfileKey(t), 2, true)
			b := ca.leaf(t, testProfileKey(t), 3, true) // same CA, same name, other SPKI
			var leaf atomic.Pointer[tls.Certificate]
			var seen atomic.Int64
			leaf.Store(&a)
			s := switchableProfileServer(t, version, &leaf, &seen)
			root := profileRoot(t, s.URL, ca.pem)
			if err := root.EnableProfiles(ctx, ""); err != nil {
				t.Fatal(err)
			}
			pinA, err := root.ProbeSPKI(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := root.AllowProfile(ctx, pinA); err != nil {
				t.Fatal(err)
			}
			live := identity.Host{Identity: smbios.Identity{SystemUUID: "synthetic-wiring"}}
			profile, err := root.OpenProfile(pinA, live)
			if err != nil {
				t.Fatal(err)
			}
			client, err := profile.Client()
			if err != nil {
				t.Fatal(err)
			}
			key := testProfileKey(t)
			cert := ca.leaf(t, key, 7, true)
			if err := client.UseCertificate(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), key); err != nil {
				t.Fatal(err)
			}

			before := seen.Load()
			resp, err := client.HTTP.Get(s.URL)
			if err != nil {
				t.Fatalf("matching SPKI refused: %v", err)
			}
			resp.Body.Close()
			if seen.Load() == before {
				t.Fatal("matching SPKI: the server received no client certificate")
			}

			leaf.Store(&b)
			client.HTTP.CloseIdleConnections()
			before = seen.Load()
			resp, err = client.HTTP.Get(s.URL)
			if resp != nil {
				resp.Body.Close()
			}
			if err == nil {
				t.Fatal("a peer with a different SPKI was accepted")
			}
			if seen.Load() != before {
				t.Fatalf("a client certificate reached a peer with a different SPKI (%d)", seen.Load()-before)
			}
		})
	}
}

// `profiles allow --spki X` must not approve X when the live verified peer
// presents a different key.
func TestAllowProfileRefusesFingerprintOfAnotherPeer(t *testing.T) {
	ctx := context.Background()
	ca := testProfileCA(t)
	a := ca.leaf(t, testProfileKey(t), 2, true)
	other := ca.leaf(t, testProfileKey(t), 3, true)
	var leaf atomic.Pointer[tls.Certificate]
	var seen atomic.Int64
	leaf.Store(&other)
	s := switchableProfileServer(t, tls.VersionTLS13, &leaf, &seen)
	root := profileRoot(t, s.URL, ca.pem)
	if err := root.EnableProfiles(ctx, ""); err != nil {
		t.Fatal(err)
	}
	leaf.Store(&a)
	pinA, err := root.ProbeSPKI(ctx)
	if err != nil {
		t.Fatal(err)
	}
	leaf.Store(&other) // the live peer is now someone else
	err = root.AllowProfile(ctx, pinA)
	if err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("allowed a fingerprint that is not the live peer's: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root.Dir, "profiles", pinA, "approved")); statErr == nil {
		t.Fatal("an approval file was written for the refused fingerprint")
	}
}
