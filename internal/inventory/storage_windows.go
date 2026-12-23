package inventory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"KiskaLE/RustDesk-ID/internal/models"

	"github.com/StackExchange/wmi"
	"golang.org/x/sys/windows"
)

func readVolumes() ([]models.Volume, error) {
	drives, err := windows.GetLogicalDrives()
	if err != nil {
		return nil, err
	}
	volumes := []models.Volume{}
	for i := range 26 {
		if drives&(1<<i) == 0 {
			continue
		}
		drive := string(rune('A'+i)) + ":"
		root, err := windows.UTF16PtrFromString(drive + `\`)
		if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
			continue
		}
		volume := models.Volume{Drive: drive}
		// Fails for a volume locked by BitLocker.
		if windows.GetDiskFreeSpaceEx(root, nil, &volume.TotalBytes, &volume.FreeBytes) != nil {
			continue
		}
		var label, fileSystem [windows.MAX_PATH + 1]uint16
		if windows.GetVolumeInformation(root, &label[0], uint32(len(label)), nil, nil, nil,
			&fileSystem[0], uint32(len(fileSystem))) == nil {
			volume.Label = windows.UTF16ToString(label[:])
			volume.FileSystem = windows.UTF16ToString(fileSystem[:])
		}
		volumes = append(volumes, volume)
	}
	return volumes, nil
}

type storage struct {
	disks     []models.Disk
	bitLocker map[string]bool // protection by drive, such as "C:"
}

type msftPhysicalDisk struct {
	FriendlyName string
	MediaType    uint16
	BusType      uint16
	HealthStatus uint16
	Size         uint64
}

type win32EncryptableVolume struct {
	DriveLetter      string
	ProtectionStatus uint32
}

var storageQueryRunning atomic.Bool

// queryStorage asks WMI for what Windows APIs offer only through a raw disk
// handle. The query cannot be cancelled and a failing disk can block it, so a
// stuck one is abandoned and not repeated until it returns.
func queryStorage(ctx context.Context) (storage, error) {
	if !storageQueryRunning.CompareAndSwap(false, true) {
		return storage{}, errors.New("the previous query is still running")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	type result struct {
		storage storage
		err     error
	}
	done := make(chan result, 1)
	go func() {
		defer storageQueryRunning.Store(false)
		var r result
		r.storage, r.err = runStorageQueries()
		done <- r
	}()
	select {
	case r := <-done:
		return r.storage, r.err
	case <-ctx.Done():
		return storage{}, ctx.Err()
	}
}

func runStorageQueries() (storage, error) {
	// wmi.Query holds a lock shared by the whole process. A separate connection
	// keeps a stuck query from blocking the others.
	service, err := wmi.InitializeSWbemServices(&wmi.Client{NonePtrZero: true})
	if err != nil {
		return storage{}, err
	}
	defer service.Close()

	var result storage
	var disks []msftPhysicalDisk
	diskErr := service.Query("SELECT FriendlyName, MediaType, BusType, HealthStatus, Size FROM MSFT_PhysicalDisk",
		&disks, nil, `root\Microsoft\Windows\Storage`)
	if diskErr != nil {
		diskErr = fmt.Errorf("MSFT_PhysicalDisk: %w", diskErr)
	} else {
		result.disks = newDisks(disks)
	}

	// The namespace is missing in Windows editions without BitLocker.
	var volumes []win32EncryptableVolume
	volumeErr := service.Query("SELECT DriveLetter, ProtectionStatus FROM Win32_EncryptableVolume",
		&volumes, nil, `root\CIMV2\Security\MicrosoftVolumeEncryption`)
	if volumeErr != nil {
		volumeErr = fmt.Errorf("Win32_EncryptableVolume: %w", volumeErr)
	} else {
		result.bitLocker = protectedDrives(volumes)
	}
	return result, errors.Join(diskErr, volumeErr)
}

func newDisks(rows []msftPhysicalDisk) []models.Disk {
	mediaTypes := map[uint16]string{3: "HDD", 4: "SSD"}
	busTypes := map[uint16]string{3: "ATA", 7: "USB", 8: "RAID", 10: "SAS", 11: "SATA", 12: "SD", 13: "MMC", 17: "NVMe"}
	health := map[uint16]string{0: "healthy", 1: "warning", 2: "unhealthy"}
	disks := make([]models.Disk, 0, len(rows))
	for _, row := range rows {
		disks = append(disks, models.Disk{
			Name:      strings.TrimSpace(row.FriendlyName),
			MediaType: mediaTypes[row.MediaType],
			BusType:   busTypes[row.BusType],
			SizeBytes: row.Size,
			Health:    health[row.HealthStatus],
		})
	}
	return disks
}

// protectedDrives leaves out volumes with an unknown status, such as locked ones.
func protectedDrives(rows []win32EncryptableVolume) map[string]bool {
	drives := make(map[string]bool, len(rows))
	for _, row := range rows {
		if row.DriveLetter != "" && row.ProtectionStatus <= 1 {
			drives[strings.ToUpper(row.DriveLetter)] = row.ProtectionStatus == 1
		}
	}
	return drives
}
