package enroll

import "github.com/FOGProject/fog-agent/internal/statedir"

// DefaultDir is where the agent keeps its key and certificate. It is under
// Program Files because only an administrator can create folders there; see
// package statedir. DPAPI wrapping of the key is a follow-up (design doc
// 4.2).
var DefaultDir = statedir.Default()
