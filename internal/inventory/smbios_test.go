package inventory

import (
	"encoding/binary"
	"testing"

	"KiskaLE/RustDesk-ID/internal/models"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// structure builds an SMBIOS structure of the given length. fields sets bytes by offset.
func structure(kind byte, length int, fields map[int]byte, values ...string) []byte {
	data := make([]byte, length)
	data[0], data[1] = kind, byte(length)
	for offset, value := range fields {
		data[offset] = value
	}
	for _, value := range values {
		data = append(append(data, value...), 0)
	}
	if len(values) == 0 {
		data = append(data, 0)
	}
	return append(data, 0)
}

func rawSMBIOS(structures ...[]byte) []byte {
	var table []byte
	for _, s := range structures {
		table = append(table, s...)
	}
	raw := append([]byte{0, 3, 4, 0}, binary.LittleEndian.AppendUint32(nil, uint32(len(table)))...)
	return append(raw, table...)
}

var system = structure(smbiosSystem, 0x1b, map[int]byte{4: 1, 5: 2, 6: 3, 7: 4},
	"Dell Inc.", "Latitude 7440", "Not Specified", "ABC1234")

func TestParseSMBIOS(t *testing.T) {
	device, modules, err := parseSMBIOS(rawSMBIOS(
		structure(smbiosBIOS, 0x18, map[int]byte{4: 1, 5: 2, 8: 3}, "Dell Inc.", "1.18.0", "11/05/2025"),
		system,
		structure(2, 8, nil), // a structure without strings
		structure(smbiosChassis, 0x16, map[int]byte{5: 0x80 | 10}),
		structure(smbiosChassis, 0x16, map[int]byte{5: 3}),
		// 16 GiB DDR5 rated 5600 MT/s and running at 5200 MT/s
		structure(smbiosMemoryDevice, 0x28, map[int]byte{
			0x0d: 0x40, 0x10: 1, 0x12: 0x22, 0x15: 0xe0, 0x16: 0x15, 0x17: 2, 0x1a: 3, 0x20: 0x50, 0x21: 0x14,
		}, "DIMM A", "Samsung", "M425R2GA3BB0-CWM  "),
		// 64 GiB in the extended size field, without a configured speed
		structure(smbiosMemoryDevice, 0x22, map[int]byte{0x0c: 0xff, 0x0d: 0x7f, 0x12: 0x1a, 0x15: 0x80, 0x16: 0x0c, 0x1d: 0, 0x1e: 1}),
		structure(smbiosMemoryDevice, 0x28, map[int]byte{0x10: 1}, "DIMM B"), // empty slot
		structure(smbiosEnd, 4, nil),
		[]byte{1, 2, 3, 4, 5}, // data after the end is ignored
	))
	require.NoError(t, err)
	assert.Equal(t, &models.Device{
		Manufacturer: "Dell Inc.", Model: "Latitude 7440", SerialNumber: "ABC1234", Chassis: "laptop",
		BIOSVersion: "1.18.0", BIOSDate: "2025-11-05",
	}, device)
	assert.Equal(t, []models.MemoryModule{
		{Slot: "DIMM A", SizeBytes: 16 << 30, Type: "DDR5", SpeedMTs: 5200, Manufacturer: "Samsung", PartNumber: "M425R2GA3BB0-CWM"},
		{SizeBytes: 64 << 30, Type: "DDR4", SpeedMTs: 3200},
	}, modules)
}

func TestParseSMBIOSVendorValues(t *testing.T) {
	device, modules, err := parseSMBIOS(rawSMBIOS(structure(smbiosSystem, 0x1b, map[int]byte{4: 1, 5: 2, 6: 3, 7: 4},
		"LENOVO", "21HM", "ThinkPad X1 Carbon Gen 11", "PF000000")))
	require.NoError(t, err)
	assert.Equal(t, "ThinkPad X1 Carbon Gen 11 21HM", device.Model)
	assert.Equal(t, []models.MemoryModule{}, modules)

	device, _, err = parseSMBIOS(rawSMBIOS(structure(smbiosSystem, 0x1b, map[int]byte{4: 1, 5: 2, 7: 9},
		"To Be Filled By O.E.M.", "0000")))
	require.NoError(t, err)
	assert.Equal(t, &models.Device{}, device)
}

func TestParseSMBIOSRejectsDamagedData(t *testing.T) {
	for name, raw := range map[string][]byte{
		"empty":            nil,
		"no system":        rawSMBIOS(structure(smbiosEnd, 4, nil)),
		"zero length":      rawSMBIOS([]byte{1, 0, 0, 0, 0, 0}),
		"length too large": rawSMBIOS([]byte{1, 200, 0, 0, 0, 0}),
	} {
		_, _, err := parseSMBIOS(raw)
		assert.Error(t, err, name)
	}
	// Truncated data must never panic.
	full := rawSMBIOS(system, system)
	for length := range full {
		_, _, _ = parseSMBIOS(full[:length])
	}
}
