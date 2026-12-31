package winpe

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// Block is the winpe block of a WIM task (design 0022 section 3). Paths are
// relative to the FOG web root.
type Block struct {
	ID     int    `json:"id"`
	Files  Files  `json:"files"`
	Config Config `json:"config"`
}

// Files names the five files of a media. The agent does not use bcd, but a
// bad bcd entry still refuses the block.
type Files struct {
	WIM    File `json:"wim"`
	SDI    File `json:"sdi"`
	BCD    File `json:"bcd"`
	Script File `json:"script"`
	Shell  File `json:"shell"`
}

// File is one download and what it must hash to.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Config is what fog.ini is written from.
type Config struct {
	Web      string `json:"web"`
	Pin      string `json:"pin"`
	Protocol string `json:"protocol"`
	// MAC and TaskID name this host and its task, so WinPE asks for no other
	// one (fogproject#4563). An older server sends neither.
	MAC    string `json:"fogmac"`
	TaskID string `json:"fogtaskid"`
}

// The forms that the FOG script accepts. Neither lets a new line into fog.ini.
var (
	macPattern  = regexp.MustCompile(`\A[0-9a-f]{2}(:[0-9a-f]{2}){5}\z`)
	taskPattern = regexp.MustCompile(`\A[1-9][0-9]{0,9}\z`)
)

// UnmarshalJSON leaves a block of the wrong shape empty, which Validate
// refuses. An error here would fail the whole poll answer, and the task
// would get no PXE fallback either.
func (b *Block) UnmarshalJSON(data []byte) error {
	type plain Block
	if err := json.Unmarshal(data, (*plain)(b)); err != nil {
		*b = Block{}
	}
	return nil
}

// The largest file of each kind the agent downloads.
const (
	maxWIM   = int64(4) << 30
	maxSDI   = int64(64) << 20
	maxOther = int64(4) << 20
)

// Validate refuses the whole block when any part of it is wrong. Nothing
// from the block is used before this passes.
func (b *Block) Validate() error {
	media := fmt.Sprintf("service/ipxe/winpe/%d/", b.ID)
	for _, f := range []struct {
		name, path string
		file       File
		max        int64
	}{
		{"wim", media + "boot.wim", b.Files.WIM, maxWIM},
		{"sdi", media + "boot.sdi", b.Files.SDI, maxSDI},
		{"bcd", media + "bcd", b.Files.BCD, maxOther},
		{"script", "service/winpe/fogwinpe.ps1", b.Files.Script, maxOther},
		{"shell", "service/winpe/winpeshl.ini", b.Files.Shell, maxOther},
	} {
		switch {
		case f.file.Path != f.path:
			return badBlock("the path of " + f.name)
		case !isSHA256(f.file.SHA256):
			return badBlock("the sha256 of " + f.name)
		case f.file.Size < 1 || f.file.Size > f.max:
			return badBlock("the size of " + f.name)
		}
	}
	for _, v := range []string{b.Config.Web, b.Config.Pin, b.Config.Protocol} {
		if strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return badBlock("a control character in config")
		}
	}
	if !strings.HasPrefix(b.Config.Web, "https://") {
		return badBlock("config web, which is not https")
	}
	if pin, err := base64.StdEncoding.DecodeString(b.Config.Pin); err != nil || len(pin) != sha256.Size {
		return badBlock("config pin")
	}
	// Both or neither. With one of them the FOG script starts no task.
	if b.Config.MAC == "" && b.Config.TaskID == "" {
		return nil
	}
	if !macPattern.MatchString(b.Config.MAC) {
		return badBlock("config fogmac")
	}
	if !taskPattern.MatchString(b.Config.TaskID) {
		return badBlock("config fogtaskid")
	}
	return nil
}

func badBlock(what string) error {
	return errors.New("the server's WinPE block is wrong (" + what + "); check the WinPE media and the HTTPS setup on the FOG server")
}

// isSHA256 is 64 lowercase hex characters.
func isSHA256(s string) bool {
	if len(s) != 2*sha256.Size || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
