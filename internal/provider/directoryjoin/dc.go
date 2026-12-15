package directoryjoin

import "errors"

// ErrDCNotFound is FindDomainController's answer when Windows finds no
// domain controller for the domain. The caller can then name the domain the
// server asked for: a wrong domain is the usual cause. Other lookup errors
// (an invalid domain string, an invalid DC name) keep their own text.
var ErrDCNotFound = errors.New("directory controller discovery failed")
