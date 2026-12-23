package inventory

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"time"

	"KiskaLE/RustDesk-ID/internal/models"
)

// SMBIOS structure types (DMTF DSP0134).
const (
	smbiosBIOS         = 0
	smbiosSystem       = 1
	smbiosChassis      = 3
	smbiosMemoryDevice = 17
	smbiosEnd          = 127
)

// smbiosStructure is one structure. Fields beyond its length read as zero,
// because older firmware reports shorter structures.
type smbiosStructure struct {
	data    []byte
	strings []string
}

func (s smbiosStructure) byte(offset int) byte {
	if offset >= len(s.data) {
		return 0
	}
	return s.data[offset]
}

func (s smbiosStructure) word(offset int) uint16 {
	if offset+2 > len(s.data) {
		return 0
	}
	return binary.LittleEndian.Uint16(s.data[offset:])
}

func (s smbiosStructure) dword(offset int) uint32 {
	if offset+4 > len(s.data) {
		return 0
	}
	return binary.LittleEndian.Uint32(s.data[offset:])
}

// text returns the string that the byte at offset refers to.
func (s smbiosStructure) text(offset int) string {
	index := int(s.byte(offset))
	if index == 0 || index > len(s.strings) {
		return ""
	}
	value := strings.TrimSpace(s.strings[index-1])
	if isPlaceholder(value) {
		return ""
	}
	return value
}

var placeholders = []string{
	"default string", "to be filled by o.e.m.", "o.e.m.", "oem", "none", "n/a", "unknown", "undefined",
	"not specified", "not available", "not applicable", "invalid", "empty", "system manufacturer",
	"system product name", "system version", "system serial number",
}

// isPlaceholder recognizes values that manufacturers forgot to fill in.
func isPlaceholder(value string) bool {
	return strings.Trim(value, "0") == "" || slices.Contains(placeholders, strings.ToLower(value))
}

// parseSMBIOS reads the RawSMBIOSData structure of GetSystemFirmwareTable.
func parseSMBIOS(raw []byte) (*models.Device, []models.MemoryModule, error) {
	const header = 8
	if len(raw) < header {
		return nil, nil, errors.New("SMBIOS data is too short")
	}
	table := raw[header:]
	if length := binary.LittleEndian.Uint32(raw[4:]); uint64(length) < uint64(len(table)) {
		table = table[:length]
	}

	device := &models.Device{}
	modules := []models.MemoryModule{}
	seenSystem := false
	for len(table) >= 4 {
		kind, length := table[0], int(table[1])
		if kind == smbiosEnd {
			break
		}
		if length < 4 || length > len(table) {
			return nil, nil, errors.New("SMBIOS structure has an invalid length")
		}
		s := smbiosStructure{data: table[:length]}
		s.strings, table = splitStrings(table[length:])

		switch kind {
		case smbiosBIOS:
			device.BIOSVersion = s.text(0x05)
			device.BIOSDate = reformatDate("01/02/2006", s.text(0x08))
		case smbiosSystem:
			seenSystem = true
			device.Manufacturer = s.text(0x04)
			device.Model = s.text(0x05)
			device.SerialNumber = s.text(0x07)
			// Lenovo stores a type number as the product and the model name as the version.
			if name := s.text(0x06); name != "" && strings.EqualFold(device.Manufacturer, "LENOVO") {
				device.Model = strings.TrimSpace(name + " " + device.Model)
			}
		case smbiosChassis:
			// A dock or an enclosure can follow the chassis of the computer.
			if device.Chassis == "" {
				device.Chassis = chassisName(s.byte(0x05) & 0x7f)
			}
		case smbiosMemoryDevice:
			if module, ok := memoryModule(s); ok {
				modules = append(modules, module)
			}
		}
	}
	if !seenSystem {
		return nil, nil, errors.New("SMBIOS data has no system information")
	}
	return device, modules, nil
}

// splitStrings returns the strings that follow a structure and the remaining
// table. The strings end with an empty one; a structure without strings is
// followed by two zero bytes.
func splitStrings(data []byte) (values []string, rest []byte) {
	for {
		end := slices.Index(data, 0)
		if end < 0 {
			return values, nil
		}
		value := data[:end]
		data = data[end+1:]
		if len(value) == 0 {
			if len(values) == 0 && len(data) > 0 {
				data = data[1:]
			}
			return values, data
		}
		values = append(values, strings.ToValidUTF8(string(value), ""))
	}
}

func memoryModule(s smbiosStructure) (models.MemoryModule, bool) {
	size := uint64(s.word(0x0c))
	switch {
	case size == 0 || size == 0xffff: // empty slot or unknown size
		return models.MemoryModule{}, false
	case size == 0x7fff:
		size = uint64(s.dword(0x1c)&0x7fffffff) << 20
	case size&0x8000 != 0:
		size = (size & 0x7fff) << 10
	default:
		size <<= 20
	}
	// The configured speed can be lower than the rated one.
	speed := s.word(0x20)
	if speed == 0 || speed == 0xffff {
		speed = s.word(0x15)
	}
	if speed == 0xffff {
		speed = 0
	}
	return models.MemoryModule{
		Slot:         s.text(0x10),
		SizeBytes:    size,
		Type:         memoryTypes[s.byte(0x12)],
		SpeedMTs:     uint32(speed),
		Manufacturer: s.text(0x17),
		PartNumber:   s.text(0x1a),
	}, true
}

var memoryTypes = map[byte]string{
	0x12: "DDR", 0x13: "DDR2", 0x18: "DDR3", 0x1a: "DDR4", 0x1b: "LPDDR", 0x1c: "LPDDR2",
	0x1d: "LPDDR3", 0x1e: "LPDDR4", 0x20: "HBM", 0x21: "HBM2", 0x22: "DDR5", 0x23: "LPDDR5",
}

func chassisName(kind byte) string {
	switch kind {
	case 3, 4, 5, 6, 7, 15, 16, 35, 36:
		return "desktop"
	case 8, 9, 10, 14, 31:
		return "laptop"
	case 11, 30, 32:
		return "tablet"
	case 13:
		return "all-in-one"
	case 17, 23, 28:
		return "server"
	default:
		return ""
	}
}

// reformatDate converts a date to YYYY-MM-DD, or to an empty string if it does
// not have the expected layout.
func reformatDate(layout, value string) string {
	date, err := time.Parse(layout, strings.TrimSpace(value))
	if err != nil {
		return ""
	}
	return date.Format(time.DateOnly)
}
