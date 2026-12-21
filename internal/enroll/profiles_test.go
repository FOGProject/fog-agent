package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FOGProject/fog-agent/internal/identity"
	"github.com/FOGProject/fog-agent/internal/identity/smbios"
)

type profileCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func testProfileKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testProfileCA(t *testing.T) profileCA {
	t.Helper()
	key := testProfileKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return profileCA{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca profileCA) leaf(t *testing.T, key *ecdsa.PrivateKey, serial int64, matchedName bool) tls.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 2)},
	}
	if matchedName {
		template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func profileRoot(t *testing.T, server string, ca []byte) *State {
	t.Helper()
	root, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root.Config.ServerURL = server
	if err := root.SaveCA(ca); err != nil {
		t.Fatal(err)
	}
	if err := root.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	return root
}

func switchableProfileServer(t *testing.T, version uint16, leaf *atomic.Pointer[tls.Certificate], seen *atomic.Int64) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	s.TLS = &tls.Config{
		MinVersion: version, MaxVersion: version, ClientAuth: tls.RequestClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return leaf.Load(), nil },
		VerifyConnection: func(cs tls.ConnectionState) error {
			seen.Add(int64(len(cs.PeerCertificates)))
			return nil
		},
	}
	// Since the test connects by IP there may be no SNI. Also provide a
	// default certificate selection via the per-connection config.
	base := s.TLS
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := base.Clone()
		cfg.GetConfigForClient = nil
		cfg.Certificates = []tls.Certificate{*leaf.Load()}
		return cfg, nil
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func TestProfileTLSVerifiesBeforeSendingClientCertificate(t *testing.T) {
	for name, version := range map[string]uint16{"TLS12": tls.VersionTLS12, "TLS13": tls.VersionTLS13} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			ca := testProfileCA(t)
			keyA := testProfileKey(t)
			a, aRenewed := ca.leaf(t, keyA, 2, true), ca.leaf(t, keyA, 3, true)
			b := ca.leaf(t, testProfileKey(t), 4, true)
			wrongName := ca.leaf(t, keyA, 5, false)
			foreignCA := testProfileCA(t)
			foreign := foreignCA.leaf(t, keyA, 6, true)
			var leaf atomic.Pointer[tls.Certificate]
			var seen atomic.Int64
			leaf.Store(&a)
			s := switchableProfileServer(t, version, &leaf, &seen)
			root := profileRoot(t, s.URL, ca.pem)
			pin, err := root.ProbeSPKI(ctx)
			if err != nil {
				t.Fatal(err)
			}
			auth, err := root.Client()
			if err != nil {
				t.Fatal(err)
			}
			auth.tlsConfig.VerifyConnection = checkSPKI(pin)
			clientKey := testProfileKey(t)
			clientCert := ca.leaf(t, clientKey, 7, true)
			if err := auth.UseCertificate(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Certificate[0]}), clientKey); err != nil {
				t.Fatal(err)
			}
			for _, step := range []struct {
				name string
				cert *tls.Certificate
				pass bool
			}{
				{"original", &a, true},
				{"changed SPKI under same CA", &b, false},
				{"renewed using original key", &aRenewed, true},
				{"correct key but wrong hostname", &wrongName, false},
				{"correct key but foreign CA", &foreign, false},
			} {
				t.Run(step.name, func(t *testing.T) {
					before := seen.Load()
					leaf.Store(step.cert)
					auth.HTTP.CloseIdleConnections()
					resp, err := auth.HTTP.Get(s.URL)
					if resp != nil {
						resp.Body.Close()
					}
					if (err == nil) != step.pass || (seen.Load() > before) != step.pass {
						t.Fatalf("error %v, client certificates received %d, expected acceptance %v",
							err, seen.Load()-before, step.pass)
					}
				})
			}
		})
	}
}

func TestProfilesSeparateCredentialLifecyclesAndPreserveLegacyBinding(t *testing.T) {
	ctx := context.Background()
	ca := testProfileCA(t)
	a := ca.leaf(t, testProfileKey(t), 2, true)
	b := ca.leaf(t, testProfileKey(t), 3, true)
	var leaf atomic.Pointer[tls.Certificate]
	var received atomic.Int64
	leaf.Store(&a)
	s := switchableProfileServer(t, tls.VersionTLS13, &leaf, &received)
	root := profileRoot(t, s.URL, ca.pem)
	live := identity.Host{Identity: smbios.Identity{SystemUUID: "synthetic-original"}}
	if _, err := root.EnsureKey(live); err != nil {
		t.Fatal(err)
	}
	cert := ca.leaf(t, root.Key, 4, true)
	issued := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	if err := root.SaveIssued(issued, 10); err != nil {
		t.Fatal(err)
	}
	root.Config.AppliedRevision = "only-a"
	if err := root.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	pinA, err := root.ProbeSPKI(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.EnableProfiles(ctx, ""); err == nil {
		t.Fatal("implicitly associated an existing single-server credential")
	}
	if err := root.EnableProfiles(ctx, pinA); err != nil {
		t.Fatal(err)
	}
	leaf.Store(&b)
	pinB, err := root.ProbeSPKI(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := root.OpenProfile(pinB, live); !errors.Is(err, ErrProfileNotApproved) {
		t.Fatalf("unapproved B was selected: %v", err)
	}
	if err := root.AllowProfile(ctx, pinB); err != nil {
		t.Fatal(err)
	}
	pb, err := root.OpenProfile(pinB, live)
	if err != nil {
		t.Fatal(err)
	}
	if !pb.Key.Equal(root.Key) || len(pb.Cert) != 0 || pb.Config.HostID != 0 || pb.Config.AppliedRevision != "" {
		t.Fatal("new profile did not inherit just the device key")
	}
	if err := pb.SaveIssued(issued, 20); err != nil {
		t.Fatal(err)
	}
	if err := pb.DropIssued(); err != nil {
		t.Fatal(err)
	}
	if err := pb.RotateIdentity(live); err != nil {
		t.Fatal(err)
	}
	pa, err := root.OpenProfile(pinA, live)
	if err != nil {
		t.Fatal(err)
	}
	if len(pa.Cert) == 0 || pa.Config.HostID != 10 || pa.Config.AppliedRevision != "only-a" || pb.Key.Equal(pa.Key) {
		t.Fatal("B revocation and key reset disturbed A's legacy binding")
	}
	loadedB, err := root.OpenProfile(pinB, live)
	if err != nil || len(loadedB.Cert) != 0 || loadedB.Config.HostID != 0 {
		t.Fatalf("B revocation did not survive reload: %v", err)
	}
	oldA, oldB := pa.Key, loadedB.Key
	clone := identity.Host{Identity: smbios.Identity{SystemUUID: "synthetic-clone"}}
	for _, profile := range []*State{pa, loadedB} {
		if rotated, err := profile.EnsureKey(clone); err != nil || !rotated || len(profile.Cert) != 0 {
			t.Fatalf("native clone guard did not invalidate the profile: rotated=%v, err=%v", rotated, err)
		}
	}
	if pa.Key.Equal(oldA) || loadedB.Key.Equal(oldB) {
		t.Fatal("a profile retained an original machine's key on a verified clone")
	}
}
