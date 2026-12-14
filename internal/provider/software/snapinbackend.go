package software

import (
	"context"
	"errors"
	"io"
	"strconv"

	"github.com/FOGProject/fog-agent/internal/provider/snapin"
)

// SnapinSpec is a snapin entry's payload (design 0020): how to detect the
// package, the revision that forces a re-run, and the snapins that install
// and remove it. Uninstall is nil when the entry has none; Install is nil
// when its snapin no longer exists on the server.
type SnapinSpec struct {
	Revision  int            `json:"revision"`
	Detect    DetectRule     `json:"detect"`
	Install   *SnapinPayload `json:"install"`
	Uninstall *SnapinPayload `json:"uninstall"`
}

// DetectRule is how a snapin entry finds its package. detect.go lists the
// types and what Value holds for each.
type DetectRule struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// SnapinPayload is one FOG snapin as the software block sends it: the file,
// its declared size and sha512, and how to run it, as a snapin task has.
type SnapinPayload struct {
	ID          int    `json:"id"`
	File        string `json:"file"`
	Size        int64  `json:"size"`
	SHA512      string `json:"sha512"`
	Args        string `json:"args"`
	RunWith     string `json:"run_with"`
	RunWithArgs string `json:"run_with_args"`
	Pack        bool   `json:"pack"`
}

// BackendSnapin is the backend name of a snapin entry.
const BackendSnapin = "snapin"

// The details of a snapin entry that cannot run. Converge's checks and the
// backend's own actions share them.
const (
	msgSnapinLatest    = "a snapin entry cannot track latest"
	msgSnapinNotWired  = "snapin backend not wired"
	msgSnapinNoPayload = "the server sent no snapin payload"
	msgNoInstall       = "the install snapin no longer exists"
	msgNoUninstall     = "this entry has no uninstall snapin"
)

// errSnapinNoKeep is why exclusive removal never runs for snapin entries.
var errSnapinNoKeep = errors.New("the snapin backend has no installed list to compare against")

// SnapinBackend runs FOG snapins as software entries (design 0020). Each
// entry's own rule detects its package, so there is no installed list.
// BackendFor returns it empty; runSoftware fills the fields.
type SnapinBackend struct {
	// Fetch streams one snapin's file to w.
	Fetch func(ctx context.Context, snapinID int, w io.Writer) error
	// WorkDir holds each run's folder and the detection scripts.
	WorkDir string
	// Revisions is the revision each entry last applied, keyed by the
	// entry id in decimal. The agent keeps it in config.json.
	Revisions map[string]int
}

// Available is true everywhere: a snapin needs no package manager.
func (s *SnapinBackend) Available() (bool, string) { return true, "" }

// Installed is empty. Converge reads each entry through Detect instead.
func (s *SnapinBackend) Installed(context.Context) (map[string]string, error) {
	return map[string]string{}, nil
}

// Wired says whether runSoftware gave the backend a fetch and a folder.
func (s *SnapinBackend) Wired() bool { return s.Fetch != nil && s.WorkDir != "" }

// Detect runs the entry's detection rule.
func (s *SnapinBackend) Detect(ctx context.Context, e Entry) (bool, string, error) {
	if e.Snapin == nil {
		return false, "", errors.New(msgSnapinNoPayload)
	}
	return detect(ctx, e.Snapin.Detect, s.WorkDir, e.ID)
}

// Reapply is true when the entry's revision is above the one last applied.
// A missing record is false: a detected package is adopted at the current
// revision, and nothing runs.
func (s *SnapinBackend) Reapply(e Entry) bool {
	if e.Snapin == nil {
		return false
	}
	applied, ok := s.Revisions[strconv.Itoa(e.ID)]
	return ok && applied < e.Snapin.Revision
}

// Keep implements Keeper and always fails, so exclusive removal never
// removes anything through this backend.
func (s *SnapinBackend) Keep(context.Context, []Entry, map[string]string) (map[string]bool, []string, error) {
	return nil, nil, errSnapinNoKeep
}

// Install runs the entry's install snapin.
func (s *SnapinBackend) Install(ctx context.Context, e Entry) Result {
	return s.run(ctx, e, func(sp *SnapinSpec) *SnapinPayload { return sp.Install }, msgNoInstall)
}

// Upgrade runs the install snapin again: a revision re-run or a version
// that differs from the pin.
func (s *SnapinBackend) Upgrade(ctx context.Context, e Entry) Result {
	return s.Install(ctx, e)
}

// Uninstall runs the entry's uninstall snapin.
func (s *SnapinBackend) Uninstall(ctx context.Context, e Entry) Result {
	return s.run(ctx, e, func(sp *SnapinSpec) *SnapinPayload { return sp.Uninstall }, msgNoUninstall)
}

// run fetches, verifies and runs the payload pick chooses, under the entry's
// timeout, and maps the snapin result to a software one. missing is the
// detail when pick finds no payload.
func (s *SnapinBackend) run(ctx context.Context, e Entry, pick func(*SnapinSpec) *SnapinPayload, missing string) Result {
	if e.Snapin == nil {
		return Result{Status: StatusCannotRun, Details: msgSnapinNoPayload}
	}
	if !s.Wired() {
		return Result{Status: StatusCannotRun, Details: msgSnapinNotWired}
	}
	p := pick(e.Snapin)
	if p == nil {
		return Result{Status: StatusCannotRun, Details: missing}
	}
	t := snapin.Task{
		ID: p.ID, SnapinID: p.ID, Name: e.Package, File: p.File, Size: p.Size, SHA512: p.SHA512,
		Args: p.Args, RunWith: p.RunWith, RunWithArgs: p.RunWithArgs, Timeout: e.Timeout, Pack: p.Pack,
	}
	r := snapin.Run(ctx, t, s.WorkDir, func(ctx context.Context, w io.Writer) error { return s.Fetch(ctx, p.ID, w) })
	return snapinResult(r)
}

// snapinResult maps what snapin.Run came back with to a software Result.
func snapinResult(r snapin.Result) Result {
	switch {
	case !r.Fetched:
		return Result{Status: StatusCannotRun, Details: "download failed: " + r.Details}
	case r.Status == snapin.StatusHashMismatch:
		return Result{Status: StatusCannotRun, Details: "hash mismatch: " + r.Details}
	case r.Status == snapin.StatusTimeout:
		return Result{Status: StatusTimeout, ExitCode: r.ExitCode, Details: r.Details}
	case r.Status == snapin.StatusCannotRun:
		return Result{Status: StatusCannotRun, Details: r.Details}
	}
	return Result{ExitCode: r.ExitCode, Details: r.Details}
}
