package inventory

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"KiskaLE/RustDesk-ID/internal/models"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	procGetSystemFirmwareTable = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemFirmwareTable")
	procTbsiGetDeviceInfo      = windows.NewLazySystemDLL("tbs.dll").NewProc("Tbsi_GetDeviceInfo")
)

func readFirmware() (*models.Device, []models.MemoryModule, error) {
	const provider = 'R'<<24 | 'S'<<16 | 'M'<<8 | 'B'
	size, _, err := procGetSystemFirmwareTable.Call(provider, 0, 0, 0)
	if size == 0 {
		return nil, nil, fmt.Errorf("GetSystemFirmwareTable: %w", err)
	}
	buffer := make([]byte, size)
	written, _, err := procGetSystemFirmwareTable.Call(provider, 0, uintptr(unsafe.Pointer(&buffer[0])), size)
	if written == 0 || written > size {
		return nil, nil, fmt.Errorf("GetSystemFirmwareTable: %w", err)
	}
	return parseSMBIOS(buffer[:written])
}

func readWindows() (*models.Windows, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer key.Close()

	info := &models.Windows{
		DisplayVersion: stringValue(key, "DisplayVersion"),
		Build:          stringValue(key, "CurrentBuild"),
		InstalledAt:    int64(integerValue(key, "InstallDate")) * 1000,
		LastBootAt:     time.Now().Add(-windows.DurationSinceBoot()).Truncate(time.Second).UnixMilli(),
		Domain:         joinedDomain(),
		RebootPending: keyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`) ||
			keyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`),
	}
	if revision := integerValue(key, "UBR"); info.Build != "" && revision != 0 {
		info.Build = fmt.Sprintf("%s.%d", info.Build, revision)
	}
	return info, nil
}

func joinedDomain() string {
	var name *uint16
	var status uint32
	if err := windows.NetGetJoinInformation(nil, &name, &status); err != nil {
		return ""
	}
	defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(name)))
	if status != windows.NetSetupDomainName {
		return ""
	}
	return windows.UTF16PtrToString(name)
}

func readSecurity() *models.Security {
	security := &models.Security{TPMVersion: tpmVersion()}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecureBoot\State`, registry.QUERY_VALUE)
	if err != nil {
		return security
	}
	defer key.Close()
	if value, _, err := key.GetIntegerValue("UEFISecureBootEnabled"); err == nil {
		enabled := value == 1
		security.SecureBoot = &enabled
	}
	return security
}

func tpmVersion() string {
	if procTbsiGetDeviceInfo.Find() != nil {
		return ""
	}
	// TPM_DEVICE_INFO
	var info struct{ structVersion, tpmVersion, interfaceType, revision uint32 }
	if code, _, _ := procTbsiGetDeviceInfo.Call(unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info))); code != 0 {
		return ""
	}
	switch info.tpmVersion {
	case 1:
		return "1.2"
	case 2:
		return "2.0"
	default:
		return ""
	}
}

var displayClass = windows.GUID{
	Data1: 0x4d36e968, Data2: 0xe325, Data3: 0x11ce,
	Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18},
}

// readGraphics lists the display adapters that are present. The registry alone
// also contains removed ones.
func readGraphics() ([]models.Graphics, error) {
	devices, err := windows.SetupDiGetClassDevsEx(&displayClass, "", 0, windows.DIGCF_PRESENT, 0, "")
	if err != nil {
		return nil, err
	}
	defer devices.Close()

	graphics := []models.Graphics{}
	for i := 0; ; i++ {
		device, err := devices.EnumDeviceInfo(i)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return graphics, nil
		}
		if err != nil {
			return nil, err
		}
		name, err := devices.DeviceRegistryProperty(device, windows.SPDRP_DEVICEDESC)
		if err != nil {
			continue
		}
		adapter := models.Graphics{Name: fmt.Sprint(name)}
		// The driver key is relative to the Class key, such as "{4d36e968-…}\0000".
		if driver, err := devices.DeviceRegistryProperty(device, windows.SPDRP_DRIVER); err == nil {
			path := `SYSTEM\CurrentControlSet\Control\Class\` + fmt.Sprint(driver)
			if key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE); err == nil {
				adapter.DriverVersion = stringValue(key, "DriverVersion")
				adapter.MemoryBytes = integerValue(key, "HardwareInformation.qwMemorySize")
				key.Close()
			}
		}
		graphics = append(graphics, adapter)
	}
}

func readApplications() ([]models.Application, error) {
	const uninstall = `Microsoft\Windows\CurrentVersion\Uninstall`
	applications := []models.Application{}
	read := func(root registry.Key, path, scope, architecture string) error {
		return eachSubkey(root, path, func(key registry.Key) {
			entry := uninstallEntry{
				displayName:     stringValue(key, "DisplayName"),
				displayVersion:  stringValue(key, "DisplayVersion"),
				publisher:       stringValue(key, "Publisher"),
				installDate:     stringValue(key, "InstallDate"),
				releaseType:     stringValue(key, "ReleaseType"),
				parentKeyName:   stringValue(key, "ParentKeyName"),
				systemComponent: integerValue(key, "SystemComponent") == 1,
			}
			if application, ok := entry.application(scope, architecture); ok {
				applications = append(applications, application)
			}
		})
	}

	if err := read(registry.LOCAL_MACHINE, `SOFTWARE\`+uninstall, "machine", "x64"); err != nil {
		return nil, err
	}
	if err := read(registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\`+uninstall, "machine", "x86"); err != nil {
		return nil, err
	}
	// Only the profiles of signed-in users are loaded. Loading the others would modify them.
	users, err := registry.USERS.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	for _, sid := range users {
		if !isUserSID(sid) {
			continue
		}
		if err := read(registry.USERS, sid+`\SOFTWARE\`+uninstall, "user", ""); err != nil {
			return nil, err
		}
	}
	return sortApplications(applications), nil
}

// eachSubkey calls visit for every readable subkey. A missing key has none.
func eachSubkey(root registry.Key, path string, visit func(key registry.Key)) error {
	parent, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer parent.Close()
	names, err := parent.ReadSubKeyNames(-1)
	if err != nil {
		return fmt.Errorf("list %s: %w", path, err)
	}
	for _, name := range names {
		key, err := registry.OpenKey(parent, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		visit(key)
		key.Close()
	}
	return nil
}

func keyExists(path string) bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	key.Close()
	return true
}

// stringValue returns an empty string for a missing value.
func stringValue(key registry.Key, name string) string {
	value, _, err := key.GetStringValue(name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(value)
}

// integerValue returns zero for a missing value.
func integerValue(key registry.Key, name string) uint64 {
	value, _, err := key.GetIntegerValue(name)
	if err != nil {
		return 0
	}
	return value
}
