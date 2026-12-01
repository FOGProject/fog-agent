// Package boot names the current boot of the operating system. The agent
// compares two readings to learn whether the machine rebooted in between.
//
// The name is an identity the OS gives each boot, not a time: a boot time
// computed from the wall clock moves when the clock is set (NTP, a VM
// resume), which would read as a reboot that never happened, or hide one
// that did.
package boot
