package enroll

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// SnapinNodeFeature is declared in the poll request. An agent that declares
// it may fetch a snapin from the storage node the entry's source names. The
// server sends a non-declaring agent no source, so it keeps the main-server
// fetch.
const SnapinNodeFeature = "snapin-node-v1"

// NodePayload streams a file from a storage node into w. The node is
// trusted by pin and nothing else: the pin is base64 of the SHA-256 of the
// leaf certificate's DER SubjectPublicKeyInfo.
//
// Chain verification is skipped on purpose. The pin arrived over the
// mutually authenticated channel to the main server, so it is the trust
// anchor, as FOS trusts a node by its pinned key. A node certificate need
// not chain to the FOG CA for this to be safe: only the holder of the pinned
// key passes the check. The agent offers the node no client certificate and
// follows no redirect.
func NodePayload(ctx context.Context, rawURL, pin, token string, w io.Writer) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("node payload: the source URL is not an https URL")
	}
	want, err := base64.StdEncoding.DecodeString(pin)
	if err != nil || len(want) != sha256.Size {
		return errors.New("node payload: the pin is not a base64 SHA-256")
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	timer := time.AfterFunc(payloadStall, func() { cancel(errPayloadStalled) })
	defer timer.Stop()
	stallError := func(err error) error {
		if errors.Is(context.Cause(ctx), errPayloadStalled) {
			return fmt.Errorf("node payload: %s sent no data for %s: %w", u.Host, payloadStall, err)
		}
		return err
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// The pin check below replaces chain verification.
			InsecureSkipVerify: true, //nolint:gosec // pinned, see the function comment
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("node payload: the node sent no certificate")
				}
				got := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
				if subtle.ConstantTimeCompare(got[:], want) != 1 {
					return errors.New("node payload: the node's key does not match the pin")
				}
				return nil
			},
		},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, CheckRedirect: refuseRedirect}

	hr, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	hr.Header.Set("Authorization", "Bearer "+token)
	return streamBody(hc, hr, timer, "node", nil, stallError, stallError, w)
}
