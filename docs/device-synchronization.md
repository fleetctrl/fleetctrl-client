# Device synchronization

Requires the Hub version providing `POST /computer/heartbeat` and `PATCH /computer/hardware-sync`. Deploy the Hub first; an older Hub returns errors for these new routes.

- Presence: immediately on service/console startup, then every minute. Runs independently of the synchronization coordinator, hardware queries, and application installations. Each HTTP attempt has a 30-second context deadline; failures are logged and retried on the next tick.
- Inventory: on startup, then every hour through the existing coordinator. Manual device/full synchronization still works. Failed hardware collection leaves the previous server inventory untouched and records a failed sync.
- Applications: existing 15-minute reconciliation schedule remains in place.

Windows CIM supplies CPU names, total physical cores and logical processors across all CPUs, installed RAM, and the Windows system volume's name, capacity and free bytes. The volume is read from `Win32_OperatingSystem.SystemDrive`, so it is not assumed to be C:. Collection is bounded to 45 seconds. The service queries WMI directly, without starting PowerShell, and reads the computer name, IP address, and logged-on user through Windows APIs.

The inventory also contains a `details` object with the firmware, Windows, security features, memory, disks, network adapters and installed applications. `internal/inventory` reads it from the registry and through Windows APIs inside the service process. Only disk types, disk health and the BitLocker status come from WMI, with a 30-second limit and a connection of their own, so a failing disk can't block other WMI queries. A section that can't be read is logged and omitted, and the Hub keeps its last value.

To avoid alarming antivirus software, the collection starts no processes, opens no raw disks, doesn't query `Win32_Product` or the installed antivirus, and doesn't load the registry of signed-out users.

The Hub uses server time for presence and inventory timestamps. Offline status is shown after five minutes without a check-in.

Validation:

```powershell
go test ./internal/... ./cmd/main/...
# Optional smoke test against the current Windows machine; it also compares
# the values with the PowerShell commands the client used before:
$env:FLEETCTRL_TEST_HARDWARE = '1'
go test ./internal/utils -run 'Hardware|ComputerInfo' -v
# Prints the detailed inventory; run as administrator to include BitLocker:
go test ./internal/inventory -run Collect -v
```
