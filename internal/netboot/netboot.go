// Package netboot arms a one-shot network boot in UEFI firmware (design
// 0013). A FOG task runs in FOS, which the machine reaches by booting from
// the network; a task reboot that lands back on the local disk has done
// nothing but take the machine away from whoever was using it.
//
// The mechanism is the EFI global variable BootNext: one UINT16 naming a
// Boot#### option, which the firmware boots once and then deletes by
// itself. Nothing here ever writes BootOrder -- a request for one boot that
// expires on its own is a very different thing from taking ownership of a
// machine-wide firmware setting on a machine that may never boot again.
package netboot

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"unicode/utf16"

	"github.com/FOGProject/fog-agent/internal/firmware"
)

// The two failures a caller must tell apart. "This machine has no UEFI" and
// "this machine has UEFI but no network boot entry" look the same from the
// outside and mean completely different things to an admin: the first is a
// BIOS box that needs its boot order set, the second is a UEFI box with PXE
// switched off in firmware setup, or firmware that never persists a network
// entry at all.
var (
	// ErrUnsupported is returned when there is no UEFI to talk to: a
	// BIOS/CSM machine, a kernel with no efivars, or macOS. It is
	// firmware.ErrUnsupported re-exported, so errors.Is works against
	// either name.
	ErrUnsupported = firmware.ErrUnsupported
	// ErrNoOption is returned when the firmware answered but holds no
	// network boot entry to point BootNext at.
	ErrNoOption = errors.New("netboot: firmware has no network boot entry")
)

// Option is one firmware boot entry that boots from the network.
type Option struct {
	// Number is the #### in Boot####.
	Number uint16
	// Description is the firmware's own label, for telling an admin which
	// entry was armed. It is never used to decide what an entry is.
	Description string
	// IPv4 is true when the device path names an IPv4 node.
	IPv4 bool
}

// String renders an option the way it should appear in a log line or a
// result detail.
func (o Option) String() string {
	return fmt.Sprintf("Boot%04X (%s)", o.Number, o.Description)
}

// loadOption is one parsed EFI_LOAD_OPTION.
type loadOption struct {
	active      bool
	network     bool
	ipv4        bool
	ipv6        bool
	description string
}

// LOAD_OPTION_ACTIVE. An entry without it is one the firmware will not
// boot, so it is not a candidate however good its device path looks.
const loadOptionActive = 0x00000001

// Device path node types and subtypes, from the UEFI spec. A per-NIC
// network boot path carries a MAC node; the IP nodes say which stack it
// uses. The vendor subtype is for Lenovo's class entry, below.
const (
	dpTypeMessaging = 0x03
	dpTypeEnd       = 0x7f

	dpMsgVendor  = 0x0a
	dpMsgMACAddr = 0x0b
	dpMsgIPv4    = 0x0c
	dpMsgIPv6    = 0x0d
)

// Lenovo ThinkPad firmware does not write a per-NIC entry with a MAC node.
// Its one network entry, "PXE BOOT", is a Messaging Vendor node: Lenovo's
// boot-class GUID followed by a 16-byte payload that names the class. The
// same GUID marks the disk, USB and "LENOVO CLOUD" (HTTPS to Lenovo)
// entries, so the payload is what says "PXE", not the GUID alone. Both are
// in device-path byte order, as the firmware stores them (issue #64:
// ThinkPad L590 BIOS R0ZET60W, T15 Gen 1 BIOS N2XET46W).
var (
	lenovoBootClassGUID = []byte{0xd2, 0x38, 0x78, 0xbc, 0x82, 0x0f, 0x60, 0x4d, 0x83, 0x16, 0xc0, 0x68, 0xee, 0x79, 0xd2, 0x5b}
	lenovoPXEClass      = []byte{0x78, 0xa8, 0x4a, 0xaf, 0x2b, 0x2a, 0xfc, 0x4e, 0xa7, 0x9c, 0xf5, 0xcc, 0x8f, 0x3d, 0x38, 0x03}
)

// isLenovoPXE reports whether a Messaging Vendor node (header included) is
// Lenovo's "PXE BOOT" class node.
func isLenovoPXE(node []byte) bool {
	const guidEnd = 4 + 16
	return len(node) >= guidEnd+16 &&
		bytes.Equal(node[4:guidEnd], lenovoBootClassGUID) &&
		bytes.Equal(node[guidEnd:guidEnd+16], lenovoPXEClass)
}

// parseLoadOption decodes an EFI_LOAD_OPTION:
//
//	UINT32           Attributes
//	UINT16           FilePathListLength
//	CHAR16           Description[]      -- NUL terminated
//	EFI_DEVICE_PATH  FilePathList[]     -- FilePathListLength bytes
//	UINT8            OptionalData[]
//
// A malformed entry is an error rather than a "not a network option": the
// two are different, and silently treating a truncated variable as "no PXE
// here" is how a machine that could have netbooted gets reported as one
// that cannot.
func parseLoadOption(b []byte) (loadOption, error) {
	var lo loadOption
	if len(b) < 6 {
		return lo, fmt.Errorf("load option is %d bytes, too short for a header", len(b))
	}
	attrs := binary.LittleEndian.Uint32(b[0:4])
	fpLen := int(binary.LittleEndian.Uint16(b[4:6]))
	lo.active = attrs&loadOptionActive != 0

	// The description is UTF-16LE up to the first NUL unit. Walking in
	// 2-byte steps and stopping at the terminator is the only way to find
	// where the device path starts.
	rest := b[6:]
	var units []uint16
	end := -1
	for i := 0; i+1 < len(rest); i += 2 {
		u := binary.LittleEndian.Uint16(rest[i : i+2])
		if u == 0 {
			end = i + 2
			break
		}
		units = append(units, u)
	}
	if end < 0 {
		return lo, errors.New("load option description is not terminated")
	}
	lo.description = string(utf16.Decode(units))

	dp := rest[end:]
	if fpLen > len(dp) {
		return lo, fmt.Errorf("device path claims %d bytes, %d present", fpLen, len(dp))
	}
	lo.network, lo.ipv4, lo.ipv6 = devicePathIsNetwork(dp[:fpLen])
	return lo, nil
}

// devicePathIsNetwork walks the device path nodes looking for the
// messaging nodes that mark a network boot. Each node is
// UINT8 Type, UINT8 SubType, UINT16 Length, where Length counts the header
// too.
//
// This is deliberately not a match on the description. "UEFI PXEv4",
// "Network Boot" and "IBA GE Slot 0100 v1550" are the same thing under
// three names, in however many languages the firmware ships, and the bytes
// already state the fact that the string only hints at.
func devicePathIsNetwork(dp []byte) (network, ipv4, ipv6 bool) {
	for len(dp) >= 4 {
		t := dp[0]
		st := dp[1]
		l := int(binary.LittleEndian.Uint16(dp[2:4]))
		// A node shorter than its own header, or longer than what is
		// left, means the path is corrupt; stop rather than loop
		// forever or read past the end.
		if l < 4 || l > len(dp) {
			return network, ipv4, ipv6
		}
		if t == dpTypeEnd {
			return network, ipv4, ipv6
		}
		if t == dpTypeMessaging {
			switch st {
			case dpMsgMACAddr:
				network = true
			case dpMsgIPv4:
				network, ipv4 = true, true
			case dpMsgIPv6:
				network, ipv6 = true, true
			case dpMsgVendor:
				// No IP node, so the path names no stack. The firmware
				// picks one itself; choose ranks it between the two.
				if isLenovoPXE(dp[:l]) {
					network = true
				}
			}
		}
		dp = dp[l:]
	}
	return network, ipv4, ipv6
}

// choose picks the entry to arm from the firmware's own BootOrder.
//
// BootOrder is the firmware's stated preference and is honoured first; the
// only reordering is by stack, through stackRank. Among entries of the same
// rank, BootOrder decides.
func choose(order []uint16, opts map[uint16]loadOption, preferIPv4 bool) (Option, bool) {
	var best Option
	bestRank, found := 0, false
	for _, n := range order {
		lo, ok := opts[n]
		if !ok || !lo.active || !lo.network {
			continue
		}
		if r := stackRank(lo, preferIPv4); !found || r < bestRank {
			best = Option{Number: n, Description: lo.description, IPv4: lo.ipv4}
			bestRank, found = r, true
		}
	}
	return best, found
}

// stackRank orders network entries by how likely they reach FOG; lower
// wins.
//
// With preferIPv4 (the machine has a usable IPv4 address) an IPv4 entry
// wins and the rest tie, as it always has. Without one -- an IPv6-only
// network, which FOG serves PXE on since the 1.6 dual-stack work -- an IPv4
// entry would look for a DHCPv4 server that is not there. Then an IPv6
// entry wins, an entry that names no stack comes next, and IPv4 is last.
// The no-stack middle matters: a MAC-only path (VirtualBox's "UEFI PXEv4
// (MAC:...)") may be PXEv4 underneath, and Lenovo's vendor entry lets the
// firmware pick, so neither may beat an entry that says IPv6.
func stackRank(lo loadOption, preferIPv4 bool) int {
	if preferIPv4 {
		if lo.ipv4 {
			return 0
		}
		return 1
	}
	switch {
	case lo.ipv6 && !lo.ipv4:
		return 0
	case !lo.ipv4:
		return 1
	default:
		return 2
	}
}

// hostHasIPv4 reports whether an interface that is up holds a usable IPv4
// address (usableIPv4). If the interfaces cannot be read it says true,
// which keeps the IPv4-first choice the agent always made.
//
// It fails toward the old behavior. A virtual adapter (Hyper-V vEthernet,
// a Docker or libvirt bridge, a VPN) with IPv4 on an otherwise IPv6-only
// machine makes it say true, and the IPv4 entry is armed as before.
// A variable so tests can pick the stack.
var hostHasIPv4 = func() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return true
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return true
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && usableIPv4(ipnet.IP) {
				return true
			}
		}
	}
	return false
}

// clatNet is 192.0.0.0/29 (RFC 7335), the IPv4 a 464XLAT client gives
// itself. It appears only on IPv6-only networks, so it is no evidence of
// a DHCPv4 server.
var clatNet = &net.IPNet{IP: net.IPv4(192, 0, 0, 0).To4(), Mask: net.CIDRMask(29, 32)}

// usableIPv4 reports whether ip is an IPv4 address a DHCPv4 network gave
// the machine: not loopback, not link-local (169.254/16, which a NIC gives
// itself when no DHCPv4 server answers), not a 464XLAT address.
func usableIPv4(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() && !clatNet.Contains(v4)
}

// The firmware accessors, replaced in tests.
var (
	readVar   = firmware.ReadVar
	writeVar  = firmware.WriteVar
	deleteVar = firmware.DeleteVar
)

// Find returns the network boot entry the agent would arm, or ErrNoOption
// when the firmware holds none. ErrUnsupported means there is no UEFI here
// at all.
func Find() (Option, error) {
	raw, err := readVar("BootOrder")
	if err != nil {
		return Option{}, err
	}
	if len(raw)%2 != 0 {
		return Option{}, fmt.Errorf("netboot: BootOrder is %d bytes, not a UINT16 list", len(raw))
	}
	order := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		order = append(order, binary.LittleEndian.Uint16(raw[i:i+2]))
	}
	opts := make(map[uint16]loadOption, len(order))
	for _, n := range order {
		b, err := readVar(fmt.Sprintf("Boot%04X", n))
		if err != nil {
			// One unreadable entry is not fatal: firmware is free to
			// list an option in BootOrder that it no longer holds, and
			// the other entries are still worth looking at.
			continue
		}
		lo, err := parseLoadOption(b)
		if err != nil {
			continue
		}
		opts[n] = lo
	}
	o, ok := choose(order, opts, hostHasIPv4())
	if !ok {
		return Option{}, ErrNoOption
	}
	return o, nil
}

// Arm sets BootNext to o, so the next boot -- and only the next -- goes to
// the network. The firmware deletes the variable as it consumes it, so
// there is nothing to undo on the far side.
func Arm(o Option) error {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], o.Number)
	return writeVar("BootNext", b[:])
}

// Disarm removes a BootNext this agent set. Only for the case where the
// reboot that the arming was for did not happen: a BootNext left behind
// would send the machine to the network on whatever boot came next, for
// whatever reason.
func Disarm() error {
	return deleteVar("BootNext")
}
