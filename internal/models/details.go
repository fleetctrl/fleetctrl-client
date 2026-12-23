package models

// Details is the extended inventory of a computer. A section that could not be
// read is nil, so the hub keeps its last reported value. An empty list means
// that there is nothing to report and clears the previous value.
type Details struct {
	Device        *Device        `json:"device,omitempty"`
	Windows       *Windows       `json:"windows,omitempty"`
	Security      *Security      `json:"security,omitempty"`
	MemoryModules []MemoryModule `json:"memory_modules,omitzero"`
	Graphics      []Graphics     `json:"graphics,omitzero"`
	Disks         []Disk         `json:"disks,omitzero"`
	Volumes       []Volume       `json:"volumes,omitzero"`
	Adapters      []Adapter      `json:"adapters,omitzero"`
	Applications  []Application  `json:"applications,omitzero"`
}

type Device struct {
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	SerialNumber string `json:"serial_number,omitempty"`
	// Chassis is "desktop", "laptop", "tablet", "all-in-one", "server" or empty.
	Chassis     string `json:"chassis,omitempty"`
	BIOSVersion string `json:"bios_version,omitempty"`
	BIOSDate    string `json:"bios_date,omitempty"` // YYYY-MM-DD
}

type Windows struct {
	DisplayVersion string `json:"display_version,omitempty"` // such as "25H2"
	Build          string `json:"build,omitempty"`           // such as "26200.7462"
	InstalledAt    int64  `json:"installed_at,omitempty"`    // epoch milliseconds
	LastBootAt     int64  `json:"last_boot_at,omitempty"`    // epoch milliseconds
	Domain         string `json:"domain,omitempty"`          // empty in a workgroup
	RebootPending  bool   `json:"reboot_pending"`
}

type Security struct {
	// SecureBoot is nil on computers without UEFI.
	SecureBoot *bool `json:"secure_boot,omitempty"`
	// TPMVersion is empty if no TPM was found.
	TPMVersion string `json:"tpm_version,omitempty"`
}

type MemoryModule struct {
	Slot         string `json:"slot,omitempty"`
	SizeBytes    uint64 `json:"size_bytes"`
	Type         string `json:"type,omitempty"`
	SpeedMTs     uint32 `json:"speed_mts,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	PartNumber   string `json:"part_number,omitempty"`
}

type Graphics struct {
	Name          string `json:"name"`
	DriverVersion string `json:"driver_version,omitempty"`
	MemoryBytes   uint64 `json:"memory_bytes,omitempty"`
}

// Disk is a physical disk.
type Disk struct {
	Name      string `json:"name"`
	MediaType string `json:"media_type,omitempty"` // "SSD" or "HDD"
	BusType   string `json:"bus_type,omitempty"`   // such as "NVMe"
	SizeBytes uint64 `json:"size_bytes"`
	Health    string `json:"health,omitempty"` // "healthy", "warning" or "unhealthy"
}

// Volume is a fixed drive with a letter.
type Volume struct {
	Drive      string `json:"drive"`
	Label      string `json:"label,omitempty"`
	FileSystem string `json:"file_system,omitempty"`
	TotalBytes uint64 `json:"total_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	// BitLocker is nil if the protection status is unknown.
	BitLocker *bool `json:"bitlocker,omitempty"`
}

type Adapter struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Type        string   `json:"type"` // "ethernet", "wifi", "cellular" or "other"
	MAC         string   `json:"mac,omitempty"`
	Physical    bool     `json:"physical"`
	Connected   bool     `json:"connected"`
	SpeedBPS    uint64   `json:"speed_bps,omitempty"`
	DHCP        bool     `json:"dhcp"`
	Addresses   []string `json:"addresses,omitempty"` // with prefix length
	Gateways    []string `json:"gateways,omitempty"`
	DNSServers  []string `json:"dns_servers,omitempty"`
}

type Application struct {
	Name         string `json:"name"`
	Version      string `json:"version,omitempty"`
	Publisher    string `json:"publisher,omitempty"`
	InstalledOn  string `json:"installed_on,omitempty"` // YYYY-MM-DD
	Architecture string `json:"architecture,omitempty"` // "x64", "x86" or empty
	// Scope is "machine" or "user" for an application installed by one user.
	Scope string `json:"scope"`
}
