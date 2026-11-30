package netboot

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"unicode/utf16"
)

// The three fixtures below are REAL EFI_LOAD_OPTION bytes, read from
// /sys/firmware/efi/efivars on a Dell Precision 7550 on 2026-09-05, with the
// efivarfs attribute word already stripped the way readVar strips it. Two
// identifying values were substituted -- the NIC MAC and the disk's
// partition GUID -- and nothing else was touched, so every field this
// package parses is exactly what that firmware emitted.
//
// Taking them from the firmware rather than writing them by hand is the
// point. A fixture built from my own reading of the spec would agree with
// the parser about any mistake they shared.
const (
	// "Windows Boot Manager": a hard-drive path, no messaging node. Its
	// OptionalData carries a Windows BCD blob that CONTAINS ITS OWN
	// 7fff0400 end-of-path node, which is why FilePathListLength has to
	// bound the walk. A parser that scanned the whole variable would read
	// past the device path into that blob.
	fixtureWindows = "010000007400570069006e0064006f0077007300200042006f006f00740020004d0061006e0061006700650072000000" +
		"04012a0001000000000800000000000000c01200000000000900112233445566778899aabbccddee0202040446005c00" +
		"4500460049005c004d006900630072006f0073006f00660074005c0042006f006f0074005c0062006f006f0074006d00" +
		"6700660077002e0065006600690000007fff040057494e444f5753000100000088000000780000004200430044004f00" +
		"42004a004500430054003d007b00390064006500610038003600320063002d0035006300640064002d00340065003700" +
		"30002d0061006300630031002d006600330032006200330034003400640034003700390035007d000000300001000000" +
		"10000000040000007fff0400"

	// "Onboard NIC(IPV4)": active, MAC node (03/0b) then IPv4 node (03/0c).
	fixtureNICv4 = "01000000d4004f006e0062006f0061007200640020004e0049004300280049005000560034002900000002010c00d041" +
		"030a0000000001010600061f030b25000200000000010000000000000000000000000000000000000000000000000000" +
		"00030c1b0000000000000000000000000000000000000000000000007fff040001047a00ef47642dc93ba041ac194d51" +
		"d01b4ce650005800450020004900500076003400200049006e00740065006c0028005200290020004500740068006500" +
		"72006e0065007400200043006f006e006e0065006300740069006f006e00200028003100310029002000490032003100" +
		"39002d004c004d0000007fff04000000424f"

	// "UEFI VBOX HARDDISK ...": a VirtualBox EFI guest's disk entry, read
	// from that VM's NVRAM on 2026-09-05. Its device path contains a
	// MESSAGING node -- type 0x03, subtype 0x12, SATA -- which is exactly
	// the case that separates "this path has a messaging node" from "this
	// path is a network boot". A check written the lazy way would arm the
	// hard disk.
	fixtureVBoxSATA = "01000000200055004500460049002000560042004f005800200048004100520044004400490053004b002000560042006" +
		"30065003000380030003800340061002d00340039003100360062003700310038002000000002010c00d041030a00000000010106000" +
		"00d03120a000000ffff00007fff04004eac0881119f594d850ee21a522c59b2"

	// "Onboard NIC(IPV6)": a network path exactly like the one above, but
	// its attributes are 00000000 -- LOAD_OPTION_ACTIVE is CLEAR. The
	// firmware will not boot it, so neither may we.
	fixtureNICv6Inactive = "00000000f5004f006e0062006f0061007200640020004e0049004300280049005000560036002900000002010c00d041" +
		"030a0000000001010600061f030b25000200000000010000000000000000000000000000000000000000000000000000" +
		"00030d3c0000000000000000000000000000000000000000000000000000000000000000000000000000000040000000" +
		"000000000000000000000000007fff040001047a00ef47642dc93ba041ac194d51d01b4ce65000580045002000490050" +
		"0076003600200049006e00740065006c002800520029002000450074006800650072006e0065007400200043006f006e" +
		"006e0065006300740069006f006e0020002800310031002900200049003200310039002d004c004d0000007fff040000" +
		"00424f"
)

// The OVMF fixtures below were read out of a QEMU guest's own NVMe-less
// varstore on 2026-09-05: an edk2-stable202608 OVMF built with
// NETWORK_PXE_BOOT_ENABLE, booted once, then its OVMF_VARS.fd parsed for
// AUTHENTICATED_VARIABLE_HEADER entries. Not one byte was substituted -- the
// MAC really is QEMU's default 52:54:00:12:34:56.
//
// Why a second machine's worth of fixtures: the 7550 set above is one
// vendor's idea of a boot entry, and this package's whole claim is that it
// reads the BYTES rather than the vendor's description string. OVMF names
// things differently ("UEFI PXEv4 (MAC:...)" against "Onboard NIC(IPV4)")
// and emits a device path with no vendor node at all, so a parser that had
// quietly grown a dependency on the Dell shape would fail here.
//
// This is also the firmware design 0013's arming half is proven on. No
// virtualization ships a network Boot#### by default -- VirtualBox persists
// none, and Fedora, Debian and openSUSE all compile OVMF without NetworkPkg
// -- so the entry these bytes came from had to be built before it could be
// captured.
const (
	// Boot0004 "UEFI PXEv4 (MAC:525400123456)": MAC node (03/0b) then IPv4
	// node (03/0c). The entry Find must choose.
	fixtureOvmfPXEv4 = "0100000056005500450046004900200050005800450076003400200028004d00410043003a0035003200350034003000" +
		"30003100320033003400350036002900000002010c00d041030a00000000010106000002030b25005254001234560000" +
		"00000000000000000000000000000000000000000000000001030c1b0000000000000000000000000000000000000000" +
		"000000007fff04004eac0881119f594d850ee21a522c59b2"
		// Boot0005 "UEFI PXEv6 (MAC:525400123456)": the same MAC node, but an
	// IPv6 node (03/0d). On a host with IPv4 the IPv4 entry beats it; on an
	// IPv6-only host it wins.
	fixtureOvmfPXEv6 = "0100000077005500450046004900200050005800450076003600200028004d00410043003a0035003200350034003000" +
		"30003100320033003400350036002900000002010c00d041030a00000000010106000002030b25005254001234560000" +
		"00000000000000000000000000000000000000000000000001030d3c0000000000000000000000000000000000000000" +
		"000000000000000000000000000000000000000040000000000000000000000000000000007fff04004eac0881119f59" +
		"4d850ee21a522c59b2"
		// Boot0003 "UEFI QEMU HARDDISK QM00003": a SATA node (03/12). A
	// MESSAGING node that is not a network node, from a second firmware --
	// the case a lazy "has a messaging node" check would arm.
	fixtureOvmfSATA = "01000000200055004500460049002000510045004d005500200048004100520044004400490053004b00200051004d00" +
		"300030003000300033002000000002010c00d041030a0000000001010600021f03120a000100ffff00007fff04004eac" +
		"0881119f594d850ee21a522c59b2"
)

// The Lenovo fixtures come from issue #64, filed 2026-11-30 (ThinkPad L590,
// BIOS R0ZET60W; a T15 Gen 1, BIOS N2XET46W, has the same layout but gave
// no bytes, so only the L590 is a fixture).
// The PXE BOOT device path is the reporter's `efibootmgr -v` byte dump,
// verbatim. The header and description around it are assembled from what
// efibootmgr printed: active, "PXE BOOT". The LENOVO CLOUD path is
// assembled from efibootmgr's decoded text (VenMsg + Uri), because the
// report did not include its bytes.
const (
	// Boot0020 "PXE BOOT": the only network entry this firmware writes,
	// with no MAC or IP node. Setting BootNext to it netboots the machine.
	fixtureLenovoPXE = "010000002800500058004500200042004f004f0054000000" +
		"030a2400d23878bc820f604d8316c068ee79d25b78a84aaf2b2afc4ea79cf5cc8f3d38037fff0400"

	// Boot0021 "LENOVO CLOUD": the same Lenovo GUID with a different class
	// payload, then an HTTPS Uri node to download.lenovo.com. Arming it
	// would send the machine to Lenovo, not to FOG.
	fixtureLenovoCloud = "0100000063004c0045004e004f0056004f00200043004c004f00550044000000" +
		"030a2400d23878bc820f604d8316c068ee79d25bad38ccbbf7edf04d959cf42aa74d3650" +
		"03183b0068747470733a2f2f646f776e6c6f61642e6c656e6f766f2e636f6d2f7063636262732f636465706c6f792f6566692f626f6f742e656669" +
		"7fff0400"
)

func TestLenovoPXEBootEntryIsANetworkBoot(t *testing.T) {
	pxe, err := parseLoadOption(mustHex(t, fixtureLenovoPXE))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if pxe.description != "PXE BOOT" || !pxe.active || !pxe.network {
		t.Fatalf("got %q active=%t network=%t, want an active network entry \"PXE BOOT\"",
			pxe.description, pxe.active, pxe.network)
	}
	cloud, err := parseLoadOption(mustHex(t, fixtureLenovoCloud))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cloud.network {
		t.Error("LENOVO CLOUD (HTTPS to Lenovo) parsed as a network boot to arm")
	}
	// The L590's BootOrder tail: LENOVO CLOUD is never chosen, PXE BOOT is.
	got, ok := choose([]uint16{0x21, 0x20}, map[uint16]loadOption{0x20: pxe, 0x21: cloud}, true)
	if !ok || got.Number != 0x20 {
		t.Errorf("choose = %v ok=%t, want Boot0020 (PXE BOOT)", got, ok)
	}
}

// The Lenovo entry has no IP node, so it is not IPv4. On a host with IPv4,
// a per-NIC IPv4 entry beats it even when BootOrder lists the Lenovo entry
// first.
func TestPerNICIPv4EntryBeatsLenovoPXE(t *testing.T) {
	pxe, err := parseLoadOption(mustHex(t, fixtureLenovoPXE))
	if err != nil {
		t.Fatal(err)
	}
	if pxe.ipv4 {
		t.Error("PXE BOOT has no IPv4 node but parsed as IPv4")
	}
	v4, err := parseLoadOption(mustHex(t, fixtureNICv4))
	if err != nil {
		t.Fatal(err)
	}
	got, ok := choose([]uint16{0x20, 3}, map[uint16]loadOption{0x20: pxe, 3: v4}, true)
	if !ok || got.Number != 3 {
		t.Errorf("choose = %v ok=%t, want the IPv4 entry Boot0003", got, ok)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	return b
}

// activate returns a copy of a load option with LOAD_OPTION_ACTIVE set, so
// the inactive IPv6 fixture can also serve as an active one without a
// second hand-written blob.
func activate(b []byte) []byte {
	out := append([]byte(nil), b...)
	binary.LittleEndian.PutUint32(out[0:4], loadOptionActive)
	return out
}

func TestRealFirmwareNetworkOptionIsRecognized(t *testing.T) {
	lo, err := parseLoadOption(mustHex(t, fixtureNICv4))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if lo.description != "Onboard NIC(IPV4)" {
		t.Errorf("description = %q, want %q", lo.description, "Onboard NIC(IPV4)")
	}
	if !lo.active {
		t.Error("the entry is marked active in firmware but parsed as inactive")
	}
	if !lo.network {
		t.Error("a path with a MAC node parsed as not a network boot")
	}
	if !lo.ipv4 {
		t.Error("a path with an IPv4 node parsed as not IPv4")
	}
}

func TestRealFirmwareDiskOptionIsNotANetworkBoot(t *testing.T) {
	lo, err := parseLoadOption(mustHex(t, fixtureWindows))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if lo.description != "Windows Boot Manager" {
		t.Errorf("description = %q, want %q", lo.description, "Windows Boot Manager")
	}
	if lo.network {
		// This is the OptionalData trap: the Windows BCD blob after the
		// device path contains bytes that look like messaging nodes, and
		// reaching them means FilePathListLength was ignored.
		t.Error("a hard-drive boot entry parsed as a network boot; the walk ran past FilePathListLength")
	}
}

// macNode is a well-formed MAC messaging node: type 0x03, subtype 0x0b,
// length 0x0025, then 33 bytes of payload. Byte-identical in shape to the
// one in the real NIC fixtures above.
func macNode() []byte {
	n := make([]byte, 0x25)
	n[0], n[1] = dpTypeMessaging, dpMsgMACAddr
	binary.LittleEndian.PutUint16(n[2:4], 0x25)
	copy(n[4:], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	return n
}

// TestOptionalDataIsNotPartOfTheDevicePath is the test that actually holds
// FilePathListLength in place.
//
// The obvious version of this test -- the real "Windows Boot Manager"
// fixture, whose OptionalData carries a BCD blob -- passes whether or not
// the length is honoured, because that device path ends with a proper
// 7fff0400 node and the walk stops there regardless. It proved nothing, and
// a mutation removing the bound survived it.
//
// This entry is built so the two differ: its device path has NO end node,
// so an unbounded walk runs straight out of the declared region and into
// OptionalData, where a MAC node is waiting. Synthetic, and deliberately
// so: it is the shape that separates the two implementations, not a shape
// any particular firmware was observed emitting.
func TestOptionalDataIsNotPartOfTheDevicePath(t *testing.T) {
	desc := utf16.Encode([]rune("Odd Entry"))
	// One ACPI node, 12 bytes, and no end-of-path node after it.
	path := make([]byte, 12)
	path[0], path[1] = 0x02, 0x01
	binary.LittleEndian.PutUint16(path[2:4], 12)

	b := make([]byte, 6)
	binary.LittleEndian.PutUint32(b[0:4], loadOptionActive)
	binary.LittleEndian.PutUint16(b[4:6], uint16(len(path)))
	for _, u := range desc {
		var x [2]byte
		binary.LittleEndian.PutUint16(x[:], u)
		b = append(b, x[:]...)
	}
	b = append(b, 0, 0)
	b = append(b, path...)
	b = append(b, macNode()...) // OptionalData: off limits

	lo, err := parseLoadOption(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if lo.network {
		t.Error("the walk read past FilePathListLength into OptionalData and found a MAC node there")
	}
}

// The end-of-path node ends the path even when FilePathListLength declares
// more bytes after it. Firmware is free to pad the declared region, and
// anything past the terminator is not part of the path -- so a MAC node
// sitting in that padding must not count.
//
// Without this, the 7fff check is unreachable by any test: inside a
// well-formed path the terminator is the last node anyway, and the walk
// would end on its own when the bytes ran out.
func TestNodesAfterTheEndOfPathNodeAreNotPartOfTheDevicePath(t *testing.T) {
	acpi := make([]byte, 12)
	acpi[0], acpi[1] = 0x02, 0x01
	binary.LittleEndian.PutUint16(acpi[2:4], 12)

	end := []byte{dpTypeEnd, 0xff, 0x04, 0x00}

	dp := append(append(append([]byte{}, acpi...), end...), macNode()...)
	if network, _, _ := devicePathIsNetwork(dp); network {
		t.Error("a MAC node in the padding after the end-of-path node was treated as part of the path")
	}
}

// Not every messaging node is a network node. A SATA disk hangs off one
// too, and arming it would boot the machine to the very disk this whole
// design exists to avoid.
func TestAMessagingNodeThatIsNotANetworkNodeDoesNotCount(t *testing.T) {
	lo, err := parseLoadOption(mustHex(t, fixtureVBoxSATA))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !strings.HasPrefix(lo.description, "UEFI VBOX HARDDISK") {
		t.Errorf("description = %q", lo.description)
	}
	if lo.network {
		t.Error("a SATA messaging node was treated as a network boot")
	}
}

func TestInactiveEntryIsNotACandidate(t *testing.T) {
	lo, err := parseLoadOption(mustHex(t, fixtureNICv6Inactive))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !lo.network {
		t.Fatal("fixture is meant to be a network path")
	}
	if lo.active {
		t.Fatal("fixture is meant to have LOAD_OPTION_ACTIVE clear")
	}
	// choose must skip it even though it is the only network entry there.
	if _, ok := choose([]uint16{4}, map[uint16]loadOption{4: lo}, true); ok {
		t.Error("choose armed an entry the firmware has marked inactive")
	}
}

func TestIPv4WinsOverIPv6EvenWhenBootOrderDisagrees(t *testing.T) {
	v4, err := parseLoadOption(mustHex(t, fixtureNICv4))
	if err != nil {
		t.Fatal(err)
	}
	v6, err := parseLoadOption(activate(mustHex(t, fixtureNICv6Inactive)))
	if err != nil {
		t.Fatal(err)
	}
	// BootOrder puts the IPv6 entry first. On a host with IPv4 the IPv4
	// entry still wins: it is the stack this network is known to serve.
	got, ok := choose([]uint16{8, 3}, map[uint16]loadOption{8: v6, 3: v4}, true)
	if !ok {
		t.Fatal("no option chosen")
	}
	if got.Number != 3 {
		t.Errorf("chose Boot%04X (%s), want the IPv4 entry Boot0003", got.Number, got.Description)
	}
}

func TestIPv6IsUsedWhenItIsTheOnlyNetworkEntry(t *testing.T) {
	v6, err := parseLoadOption(activate(mustHex(t, fixtureNICv6Inactive)))
	if err != nil {
		t.Fatal(err)
	}
	got, ok := choose([]uint16{8}, map[uint16]loadOption{8: v6}, true)
	if !ok {
		t.Fatal("an active network entry was rejected because it is IPv6")
	}
	if got.Number != 8 || got.IPv4 {
		t.Errorf("got %v ipv4=%t, want Boot0008 ipv4=false", got, got.IPv4)
	}
}

// On an IPv6-only network the IPv4 entry would look for a DHCPv4 server
// that is not there. FOG serves PXE over IPv6, so the IPv6 entry wins,
// even where BootOrder lists the IPv4 entry first.
func TestIPv6WinsWhenTheMachineHasNoIPv4(t *testing.T) {
	v4, err := parseLoadOption(mustHex(t, fixtureNICv4))
	if err != nil {
		t.Fatal(err)
	}
	v6, err := parseLoadOption(activate(mustHex(t, fixtureNICv6Inactive)))
	if err != nil {
		t.Fatal(err)
	}
	got, ok := choose([]uint16{3, 8}, map[uint16]loadOption{3: v4, 8: v6}, false)
	if !ok || got.Number != 8 {
		t.Errorf("chose Boot%04X ok=%t, want the IPv6 entry Boot0008", got.Number, ok)
	}
	// An IPv4 entry is still armed when it is the only one: better a
	// boot that may reach a server than a task that never moves.
	got, ok = choose([]uint16{3}, map[uint16]loadOption{3: v4}, false)
	if !ok || got.Number != 3 {
		t.Errorf("chose Boot%04X ok=%t, want the only entry Boot0003", got.Number, ok)
	}
}

// Without IPv4, an entry that names no stack ranks between IPv6 and IPv4.
// It may be PXEv4 underneath (VirtualBox's MAC-only "UEFI PXEv4"), so it
// must not beat an IPv6 entry; Lenovo's vendor entry lets the firmware
// pick, so it does beat an IPv4 one.
func TestAnEntryWithNoStackRanksBetweenIPv6AndIPv4(t *testing.T) {
	v4, err := parseLoadOption(mustHex(t, fixtureNICv4))
	if err != nil {
		t.Fatal(err)
	}
	v6, err := parseLoadOption(activate(mustHex(t, fixtureNICv6Inactive)))
	if err != nil {
		t.Fatal(err)
	}
	pxe, err := parseLoadOption(mustHex(t, fixtureLenovoPXE))
	if err != nil {
		t.Fatal(err)
	}
	if pxe.ipv4 || pxe.ipv6 {
		t.Fatalf("PXE BOOT parsed ipv4=%t ipv6=%t, want neither", pxe.ipv4, pxe.ipv6)
	}
	opts := map[uint16]loadOption{3: v4, 8: v6, 0x20: pxe}

	got, _ := choose([]uint16{3, 0x20, 8}, opts, false)
	if got.Number != 8 {
		t.Errorf("no IPv4: chose Boot%04X, want the IPv6 entry Boot0008", got.Number)
	}
	got, _ = choose([]uint16{3, 0x20}, opts, false)
	if got.Number != 0x20 {
		t.Errorf("no IPv4: chose Boot%04X, want PXE BOOT over the IPv4 entry", got.Number)
	}
}

func TestUsableIPv4(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"10.0.0.5", true},
		{"192.168.1.20", true},
		{"127.0.0.1", false},      // loopback
		{"169.254.10.3", false},   // self-assigned, no DHCPv4 answered
		{"192.0.0.2", false},      // 464XLAT, only on IPv6-only networks
		{"192.0.0.8", true},       // just outside 192.0.0.0/29
		{"2001:db8::1", false},    // not IPv4 at all
		{"::ffff:10.0.0.5", true}, // IPv4-mapped form of a real address
	} {
		if got := usableIPv4(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("usableIPv4(%s) = %t, want %t", tc.ip, got, tc.want)
		}
	}
}

// Find asks the host which stack it has. Drive it end to end with the
// real fixtures, so the wiring from hostHasIPv4 to choose is pinned.
func TestFindPicksTheEntryForTheHostsStack(t *testing.T) {
	oldRead, oldV4 := readVar, hostHasIPv4
	t.Cleanup(func() { readVar, hostHasIPv4 = oldRead, oldV4 })
	vars := map[string][]byte{
		"BootOrder": {0x03, 0x00, 0x08, 0x00},
		"Boot0003":  mustHex(t, fixtureNICv4),
		"Boot0008":  activate(mustHex(t, fixtureNICv6Inactive)),
	}
	readVar = func(name string) ([]byte, error) {
		if b, ok := vars[name]; ok {
			return b, nil
		}
		return nil, errors.New("no such variable")
	}
	for _, tc := range []struct {
		v4   bool
		want uint16
	}{{true, 3}, {false, 8}} {
		hostHasIPv4 = func() bool { return tc.v4 }
		got, err := Find()
		if err != nil || got.Number != tc.want {
			t.Errorf("hostHasIPv4=%t: got %v err=%v, want Boot%04X", tc.v4, got, err, tc.want)
		}
	}
}

func TestBootOrderIsHonouredAmongEqualEntries(t *testing.T) {
	v6, err := parseLoadOption(activate(mustHex(t, fixtureNICv6Inactive)))
	if err != nil {
		t.Fatal(err)
	}
	opts := map[uint16]loadOption{8: v6, 9: v6}
	for _, tc := range []struct {
		order []uint16
		want  uint16
	}{
		{[]uint16{8, 9}, 8},
		{[]uint16{9, 8}, 9},
	} {
		got, ok := choose(tc.order, opts, true)
		if !ok || got.Number != tc.want {
			t.Errorf("order %v: got Boot%04X ok=%t, want Boot%04X", tc.order, got.Number, ok, tc.want)
		}
	}
}

func TestAMalformedOptionIsAnErrorNotANonNetworkAnswer(t *testing.T) {
	full := mustHex(t, fixtureNICv4)
	cases := []struct {
		name string
		in   []byte
	}{
		{"shorter than the header", full[:4]},
		{"description never terminates", func() []byte {
			// Strip the NUL that ends the description so the scan runs off
			// the end.
			b := append([]byte(nil), full...)
			for i := 6; i+1 < len(b); i += 2 {
				if b[i] == 0 && b[i+1] == 0 {
					b[i] = 'x'
				}
			}
			return b
		}()},
		{"device path longer than the bytes present", func() []byte {
			b := append([]byte(nil), full...)
			binary.LittleEndian.PutUint16(b[4:6], 0xfff0)
			return b
		}()},
	}
	for _, tc := range cases {
		if _, err := parseLoadOption(tc.in); err == nil {
			// Silently answering "not a network boot" here would report a
			// machine that CAN netboot as one that cannot, and the admin
			// would have no way to tell that from the truth.
			t.Errorf("%s: parsed without error", tc.name)
		}
	}
}

func TestATruncatedDevicePathNodeStopsTheWalk(t *testing.T) {
	// A node claiming to be longer than what remains, and a node claiming
	// to be shorter than its own 4-byte header, must both terminate the
	// walk rather than loop or read out of bounds.
	for _, dp := range [][]byte{
		{0x03, 0x0b, 0xff, 0xff},
		{0x03, 0x0b, 0x00, 0x00},
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("device path %x panicked: %v", dp, r)
				}
			}()
			devicePathIsNetwork(dp)
		}()
	}
}

// fakeFirmware stands in for the platform readVar during Find().
type fakeFirmware struct {
	vars map[string][]byte
	err  error
}

func (f fakeFirmware) read(name string) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	b, ok := f.vars[name]
	if !ok {
		return nil, fmt.Errorf("no variable %s", name)
	}
	return b, nil
}

func bootOrder(nums ...uint16) []byte {
	b := make([]byte, 0, len(nums)*2)
	for _, n := range nums {
		var x [2]byte
		binary.LittleEndian.PutUint16(x[:], n)
		b = append(b, x[:]...)
	}
	return b
}

func withFirmware(t *testing.T, f fakeFirmware) {
	t.Helper()
	old, oldV4 := readVar, hostHasIPv4
	readVar = f.read
	// Pin the stack, so the result does not depend on the test machine.
	hostHasIPv4 = func() bool { return true }
	t.Cleanup(func() { readVar, hostHasIPv4 = old, oldV4 })
}

// This is the machine the fixtures came from: BootOrder 0001,0000,0003,0008,
// 0002, where 0003 is the active IPv4 NIC entry.
func TestFindPicksTheNetworkEntryOutOfARealBootOrder(t *testing.T) {
	withFirmware(t, fakeFirmware{vars: map[string][]byte{
		"BootOrder": bootOrder(1, 0, 3, 8, 2),
		"Boot0000":  mustHex(t, fixtureWindows),
		"Boot0001":  mustHex(t, fixtureWindows),
		"Boot0002":  mustHex(t, fixtureWindows),
		"Boot0003":  mustHex(t, fixtureNICv4),
		"Boot0008":  activate(mustHex(t, fixtureNICv6Inactive)),
	}})
	got, err := Find()
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if got.Number != 3 {
		t.Errorf("Find chose %v, want Boot0003", got)
	}
}

// The same three questions, asked of a completely different firmware. The
// entries here are OVMF's, and their real BootOrder is 0000..0008 -- the
// entries left out are Fv()/FvFile() application options (the boot menu,
// firmware setup, the internal shell) with no messaging node of any kind,
// which the Windows fixture above already covers.
func TestFindPicksPXEv4OutOfAnOvmfBootOrder(t *testing.T) {
	withFirmware(t, fakeFirmware{vars: map[string][]byte{
		"BootOrder": bootOrder(3, 4, 5),
		"Boot0003":  mustHex(t, fixtureOvmfSATA),
		"Boot0004":  mustHex(t, fixtureOvmfPXEv4),
		"Boot0005":  mustHex(t, fixtureOvmfPXEv6),
	}})
	got, err := Find()
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if got.Number != 4 {
		t.Errorf("Find chose %v, want Boot0004", got)
	}
	if !got.IPv4 {
		t.Error("the PXEv4 entry parsed as not IPv4")
	}
	// The description is reported to an admin, never used to decide. It is
	// checked here only because a wrong one would mean the UTF-16 walk
	// found the device path in the wrong place.
	if got.Description != "UEFI PXEv4 (MAC:525400123456)" {
		t.Errorf("description = %q", got.Description)
	}
}

// OVMF lists PXEv4 before PXEv6, so the previous test would pass even on a
// parser that just took the first network entry. This one puts IPv6 first.
func TestOvmfIPv4WinsWhenTheFirmwareListsIPv6First(t *testing.T) {
	withFirmware(t, fakeFirmware{vars: map[string][]byte{
		"BootOrder": bootOrder(5, 4),
		"Boot0004":  mustHex(t, fixtureOvmfPXEv4),
		"Boot0005":  mustHex(t, fixtureOvmfPXEv6),
	}})
	got, err := Find()
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if got.Number != 4 {
		t.Errorf("Find chose %v, want Boot0004: the host has IPv4, so the IPv4 entry wins", got)
	}
}

// A SATA node is type 0x03 -- messaging -- in this firmware exactly as in
// VirtualBox's. Two vendors doing the same thing is the argument for
// checking the SUBTYPE rather than the type.
func TestOvmfDiskOptionIsNotANetworkBoot(t *testing.T) {
	lo, err := parseLoadOption(mustHex(t, fixtureOvmfSATA))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if lo.network {
		t.Error("a SATA device path parsed as a network boot")
	}
}

func TestFindReportsNoOptionWhenNothingNetboots(t *testing.T) {
	// A machine whose firmware lists only disk entries. This is the
	// VirtualBox case measured in design 0013: the Boot Manager offers
	// "UEFI PXEv4" interactively but persists no Boot#### for it, so
	// BootNext has nothing to point at and the agent must not reboot.
	withFirmware(t, fakeFirmware{vars: map[string][]byte{
		"BootOrder": bootOrder(0, 1),
		"Boot0000":  mustHex(t, fixtureWindows),
		"Boot0001":  mustHex(t, fixtureWindows),
	}})
	_, err := Find()
	if !errors.Is(err, ErrNoOption) {
		t.Errorf("Find error = %v, want ErrNoOption", err)
	}
}

func TestFindSurfacesUnsupportedRatherThanNoOption(t *testing.T) {
	// A BIOS machine and a UEFI machine with PXE switched off are
	// different problems with different fixes, so they must not collapse
	// into one error.
	withFirmware(t, fakeFirmware{err: ErrUnsupported})
	_, err := Find()
	if !errors.Is(err, ErrUnsupported) {
		t.Errorf("Find error = %v, want ErrUnsupported", err)
	}
	if errors.Is(err, ErrNoOption) {
		t.Error("a machine with no UEFI was reported as one with no network entry")
	}
}

func TestFindSkipsAnEntryBootOrderNamesButFirmwareDoesNotHold(t *testing.T) {
	// Firmware is free to list an option number it no longer stores. That
	// must not stop the others being considered.
	withFirmware(t, fakeFirmware{vars: map[string][]byte{
		"BootOrder": bootOrder(7, 3),
		"Boot0003":  mustHex(t, fixtureNICv4),
	}})
	got, err := Find()
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if got.Number != 3 {
		t.Errorf("Find chose %v, want Boot0003", got)
	}
}

func TestArmWritesTheOptionNumberLittleEndian(t *testing.T) {
	var gotName string
	var gotData []byte
	old := writeVar
	writeVar = func(name string, data []byte) error {
		gotName, gotData = name, append([]byte(nil), data...)
		return nil
	}
	t.Cleanup(func() { writeVar = old })

	if err := Arm(Option{Number: 0x0103}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	if gotName != "BootNext" {
		t.Errorf("wrote %q, want BootNext", gotName)
	}
	// Two bytes, low byte first. Writing 0x0103 as {01,03} would arm
	// Boot0301, which is a different entry or none at all.
	if len(gotData) != 2 || gotData[0] != 0x03 || gotData[1] != 0x01 {
		t.Errorf("wrote % x, want 03 01", gotData)
	}
}

// A description is only ever shown to a person. Pinning it here keeps the
// UTF-16 decode honest, since every other assertion in this file would pass
// with a garbled string.
func TestDescriptionsAreDecodedAsUTF16(t *testing.T) {
	want := "Onboard NIC(IPV4)"
	lo, err := parseLoadOption(mustHex(t, fixtureNICv4))
	if err != nil {
		t.Fatal(err)
	}
	if lo.description != want {
		t.Fatalf("description = %q, want %q", lo.description, want)
	}
	if got := string(utf16.Decode(utf16.Encode([]rune(want)))); got != lo.description {
		t.Errorf("round trip mismatch: %q", got)
	}
}
