package enroll

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/FOGProject/fog-agent/internal/identity"
)

const profilesFile = "server-profiles"

var ErrProfileNotApproved = errors.New("server SPKI has no approved credential profile")

// ProbeSPKI opens an anonymous TLS connection using the normal server name
// and trust settings. It never uses an enrollment key or client certificate.
func (st *State) ProbeSPKI(ctx context.Context) (string, error) {
	u, err := url.Parse(st.Config.ServerURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", errors.New("credential profiles require an HTTPS server URL")
	}
	c, err := st.Client()
	if err != nil {
		return "", err
	}
	cfg := c.tlsConfig.Clone()
	cfg.ServerName = u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	d := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: 5 * time.Second}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(cfg.ServerName, port))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return verifiedSPKI(conn.(*tls.Conn).ConnectionState())
}

func verifiedSPKI(cs tls.ConnectionState) (string, error) {
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return "", errors.New("server must pass HTTPS certificate verification before SPKI selection")
	}
	sum := sha256.Sum256(cs.VerifiedChains[0][0].RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:]), nil
}

func checkSPKI(want string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		got, err := verifiedSPKI(cs)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("%w: TLS peer changed", ErrProfileNotApproved)
		}
		return nil
	}
}

func validSPKI(pin string) bool {
	raw, err := hex.DecodeString(pin)
	return err == nil && len(raw) == sha256.Size && pin == strings.ToLower(pin)
}

// Profiles returns the explicitly bound legacy SPKI (if any) and whether
// profile mode was enabled. A malformed opt-in file fails closed.
func (st *State) Profiles() (legacy string, enabled bool, err error) {
	b, err := os.ReadFile(filepath.Join(st.Dir, profilesFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	legacy = strings.TrimSpace(string(b))
	if legacy != "" && !validSPKI(legacy) {
		return "", false, errors.New("invalid legacy server SPKI")
	}
	return legacy, true, nil
}

// EnableProfiles binds an existing single-server state only to a fingerprint
// independently confirmed by the operator and matched by the live TLS peer.
func (st *State) EnableProfiles(ctx context.Context, legacy string) error {
	value, enabled, err := st.Profiles()
	if err != nil {
		return err
	}
	if enabled {
		if value == legacy {
			return nil
		}
		return errors.New("credential profiles are already enabled")
	}
	if len(st.Cert) > 0 && legacy == "" {
		return errors.New("existing credentials require an explicitly verified --legacy-spki")
	}
	if legacy != "" {
		if len(st.Cert) == 0 {
			return errors.New("no existing credential to bind to --legacy-spki")
		}
		if err := st.confirmSPKI(ctx, legacy); err != nil {
			return err
		}
		seed, err := Load(filepath.Join(st.Dir, "profile-device"))
		if err != nil {
			return err
		}
		if err := copyDeviceKey(st.Dir, seed.Dir); err != nil {
			return err
		}
	}
	return writeFile(filepath.Join(st.Dir, profilesFile), []byte(legacy+"\n"), 0600)
}

func (st *State) confirmSPKI(ctx context.Context, expected string) error {
	if !validSPKI(expected) {
		return errors.New("expected a lowercase SHA-256 SPKI fingerprint")
	}
	got, err := st.ProbeSPKI(ctx)
	if err != nil {
		return err
	}
	if got != expected {
		return errors.New("verified server SPKI differs from the fingerprint supplied by the operator")
	}
	return nil
}

func (st *State) AllowProfile(ctx context.Context, pin string) error {
	legacy, enabled, err := st.Profiles()
	if err != nil {
		return err
	}
	if !enabled {
		return errors.New("enable credential profiles first")
	}
	if err := st.confirmSPKI(ctx, pin); err != nil {
		return err
	}
	if pin == legacy {
		return nil
	}
	dir := filepath.Join(st.Dir, "profiles", pin)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, "approved"), []byte(pin+"\n"), 0600)
}

// OpenProfile opens a particular previously approved server. Profile-local
// rotations write only to their own directory. A new profile starts with the
// local device key and its SMBIOS record; it never inherits an issued cert,
// host ID, pending token, or any of another server's operating state.
func (st *State) OpenProfile(pin string, live identity.Host) (*State, error) {
	legacy, enabled, err := st.Profiles()
	if err != nil {
		return nil, err
	}
	if !enabled || !validSPKI(pin) {
		return nil, ErrProfileNotApproved
	}
	if legacy == pin {
		st.profileSPKI = pin
		return st, nil
	}
	dir := filepath.Join(st.Dir, "profiles", pin)
	approval, err := os.ReadFile(filepath.Join(dir, "approved"))
	if errors.Is(err, os.ErrNotExist) || (err == nil && strings.TrimSpace(string(approval)) != pin) {
		return nil, ErrProfileNotApproved
	}
	if err != nil {
		return nil, err
	}
	profile, err := Load(dir)
	if err != nil {
		return nil, err
	}
	if profile.Key == nil {
		seed, err := Load(filepath.Join(st.Dir, "profile-device"))
		if err != nil {
			return nil, err
		}
		if _, err := seed.EnsureKey(live); err != nil {
			return nil, err
		}
		if err := copyDeviceKey(seed.Dir, dir); err != nil {
			return nil, err
		}
		profile, err = Load(dir)
		if err != nil {
			return nil, err
		}
	}
	profile.Config.ServerURL = st.Config.ServerURL
	profile.Config.SystemTrust = st.Config.SystemTrust
	profile.profileSPKI = pin
	profile.trustDir = st.Dir
	return profile, nil
}

// Record identity first. If interrupted before the key write, Load treats
// the target as uninitialized and the next open retries the copy.
func copyDeviceKey(src, dst string) error {
	for _, name := range []string{identityFile, keyFile} {
		data, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		if err := writeFile(filepath.Join(dst, name), data, 0600); err != nil {
			return err
		}
	}
	return nil
}

func (st *State) ProfileBound() bool { return st.profileSPKI != "" }

func (st *State) ProfileSPKI() string { return st.profileSPKI }

// DeviceDir holds state for the one executable installed on this device,
// including its signed-update rollback and manifest replay floor.
func (st *State) DeviceDir() string {
	if st.trustDir != "" {
		return st.trustDir
	}
	return st.Dir
}
