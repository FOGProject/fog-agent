package identity

import (
	"fmt"
	"os"
	"strings"

	"github.com/FOGProject/fog-agent/internal/identity/smbios"
)

// readSMBIOS reads the kernel's decoded DMI fields. product_serial,
// board_serial and chassis_asset_tag are root-only (0400); the agent runs as
// root, but a non-root `fog-agent identity` still reports the UUID and says
// which fields it could not read.
func readSMBIOS() Host {
	var h Host
	read := func(name string) string {
		b, err := os.ReadFile("/sys/class/dmi/id/" + name)
		if err != nil {
			h.Warnings = append(h.Warnings, fmt.Sprintf("%s: %v", name, err))
			return ""
		}
		return strings.TrimRight(string(b), "\n")
	}
	h.SystemUUID = read("product_uuid")
	h.SystemSerial = read("product_serial")
	h.BoardSerial = read("board_serial")
	h.ChassisAsset = read("chassis_asset_tag")
	h.SMBIOSVersion = entryPointVersion(&h)
	h.MemorySerials = memorySerials(&h)
	return h
}

// memorySerials parses the kernel's raw structure table with the shared
// parser, so Linux and Windows apply the iPXE type 17 rule from one place.
// Root only (0400). On a read or parse error it records a warning and keeps
// whatever serials were parsed before the error.
func memorySerials(h *Host) []string {
	b, err := os.ReadFile("/sys/firmware/dmi/tables/DMI")
	if err != nil {
		h.Warnings = append(h.Warnings, fmt.Sprintf("DMI: %v", err))
		return nil
	}
	// The version only decides the UUID byte order, which this call
	// discards, so an unreadable version (already warned) is harmless.
	var major, minor int
	fmt.Sscanf(h.SMBIOSVersion, "%d.%d", &major, &minor)
	id, err := smbios.Parse(b, major, minor)
	if err != nil {
		h.Warnings = append(h.Warnings, fmt.Sprintf("DMI: %v", err))
	}
	return id.MemorySerials
}

// entryPointVersion reads the raw anchor the kernel used. "_SM3_" carries
// major/minor at bytes 7 and 8, "_SM_" at bytes 6 and 7. Root only.
func entryPointVersion(h *Host) string {
	b, err := os.ReadFile("/sys/firmware/dmi/tables/smbios_entry_point")
	if err != nil {
		h.Warnings = append(h.Warnings, fmt.Sprintf("smbios_entry_point: %v", err))
		return ""
	}
	switch {
	case len(b) >= 9 && string(b[:5]) == "_SM3_":
		return fmt.Sprintf("%d.%d", b[7], b[8])
	case len(b) >= 8 && string(b[:4]) == "_SM_":
		return fmt.Sprintf("%d.%d", b[6], b[7])
	}
	return ""
}
