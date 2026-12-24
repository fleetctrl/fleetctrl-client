# FleetCtrl Client for Windows

FleetCtrl Client consists of two programs:

- `fleetctrl-client.exe` – a Windows service that communicates with the FleetCtrl server.
- `fleetctrl-ui.exe` – a local desktop application for monitoring the service.

The MSI package is recommended for standard installations. It installs both
programs, registers the service, and creates a **FleetCtrl** shortcut in the
Start menu.

## Build Requirements

Build the client on 64-bit Windows 10 or Windows 11. Both EXE files can also be
cross-compiled on Linux or macOS (see
[Cross-Compiling on Linux or macOS](#cross-compiling-on-linux-or-macos)); the MSI
package requires Windows.

- [Go](https://go.dev/dl/) with the Go 1.26 toolchain for Wails v2.13.0
- [Node.js 20 or later](https://nodejs.org/en/download)
- Git
- Microsoft Edge WebView2 Runtime
- for the MSI package, also install the [.NET SDK](https://dotnet.microsoft.com/download)
  and WiX Toolset v4

You can check the installed tool versions in PowerShell:

```powershell
go version
node --version
npm --version
dotnet --version
```

## Building the EXE Files

### Option A: PowerShell

Run the following commands from the repository root:

```powershell
$env:GOTOOLCHAIN = "go1.26.0"
New-Item -ItemType Directory -Force .\bin | Out-Null

go run ./scripts/winres
go build -o .\bin\fleetctrl-client.exe .\cmd\main

Push-Location .\cmd\ui
go run github.com/wailsapp/wails/v2/cmd/wails@v2.13.0 build `
  -clean `
  -platform windows/amd64 `
  -webview2 download `
  -o fleetctrl-ui.exe
Pop-Location

Copy-Item .\cmd\ui\build\bin\fleetctrl-ui.exe `
  .\bin\fleetctrl-ui.exe -Force
```

When building the UI, Wails automatically runs `npm install` and
`npm run build` as configured in `cmd/ui/wails.json`.

`go run ./scripts/winres` writes `cmd\main\rsrc_windows_amd64.syso` with the
version information, icon, and manifest of the service, and `go build` links it
into the EXE. Windows shows the version information in the file properties, and
antivirus and application control rules (AppLocker, WDAC) can match it. The
version comes from `internal/const/consts.go`; pass `-version 2.4.1` to override
it. The `.syso` file is generated, so Git ignores it. The desktop UI takes its
version information from the `info` section of `cmd/ui/wails.json`. The
`Build and Release` workflow sets `productVersion` there to the release version,
and local builds show the Wails default 1.0.0.

The `GOTOOLCHAIN` setting selects Go 1.26 for this PowerShell session and
downloads it automatically if needed. Wails v2.13.0 bindings generation can
fail with Go 1.27 with `package "context" without types`. Changing the `go`
version in `go.mod` does not force an installed newer Go to use an older
toolchain. The Make targets below select Go 1.26 automatically as well.

The resulting files are:

```text
bin\fleetctrl-client.exe
bin\fleetctrl-ui.exe
```

### Option B: Make

If you use Git Bash, MSYS2, or another environment with GNU Make:

```bash
make build
```

To embed a specific version into the service and its file properties, pass
`VERSION`:

```bash
make build VERSION=2.4.1
```

To build only the service or only the desktop UI, run:

```bash
make build-client
make build-ui
```

### Cross-Compiling on Linux or macOS

The project does not use cgo, so both EXE files can be built on Linux or macOS
without a C cross-compiler. Install Go, Node.js, and GNU Make, then run from the
repository root:

```bash
make build
```

The Make targets build the service with `GOOS=windows GOARCH=amd64
CGO_ENABLED=0` and the UI with Wails using `-platform windows/amd64`. To build
the service manually:

```bash
GOTOOLCHAIN=go1.26.0 go run ./scripts/winres
GOTOOLCHAIN=go1.26.0 GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -o bin/fleetctrl-client.exe ./cmd/main
```

Set `GOOS` and `GOARCH` only for this `go build` command. Do not export them for
`go run ./scripts/winres` or the Wails build, because `go run` would then build
those tools for Windows and they could not run on the build machine.

The MSI package cannot be built this way, because WiX Toolset v4 runs only on
Windows. Copy the EXE files to a Windows machine to create the MSI, or use the
`Build and Release` GitHub Actions workflow.

## Creating the MSI Installer

First, install WiX Toolset and the extensions used by the installer:

```powershell
dotnet tool install --global wix
wix extension add -g WixToolset.UI.wixext
wix extension add -g WixToolset.Util.wixext
wix --version
```

Then build both EXE files as described in the previous section and create the
MSI package. Replace the version value with the current three-part product
version:

```powershell
$Version = "2.0.2"

wix build .\installer\installer.wxs `
  -ext WixToolset.UI.wixext `
  -ext WixToolset.Util.wixext `
  -d Version=$Version `
  -arch x64 `
  -o .\bin\fleetctrl-client.msi
```

The resulting installer will be located at `bin\fleetctrl-client.msi`.

## Code Signing

Signing the EXE and MSI files with a certificate that is trusted on managed
computers lets you allow FleetCtrl by publisher instead of by file hash or path.
FleetCtrl can verify updates with a self-signed certificate without Active
Directory or changes to Windows trust stores.

### Installing without Active Directory

Verify the first MSI against a SHA-256 hash obtained independently from the
publisher before running it as an administrator. Windows may show an unknown
publisher warning. Older clients that require Windows trust need a one-time
manual upgrade if Windows does not yet trust the certificate.

Leave the optional publisher checkbox off for FleetCtrl updates alone.
Selecting it on a fresh install adds the public self-signed certificate to
the Local Machine Trusted Publishers and Trusted Root Certification Authorities
stores. Compare the displayed SHA-256 fingerprint with your own copy of the
certificate before opting in. This grants trust to other code signed with
that certificate for all users. Uninstall leaves the certificate in place.
Remove it manually from both stores if it is no longer needed.

For unattended deployments, see [Silent installation with publisher trust](#silent-installation-with-publisher-trust).
The private key stays on the signing system.

Signed workflow builds embed the public DER certificate as Base64 through
the Go linker variable `KiskaLE/RustDesk-ID/internal/publisher.CertificateDER`.
Signing a local build without this setting does not enable automatic updates.
Run `client.exe verify-update path-to-update.msi` to check the publisher
without installing the update.

### Creating the Certificate

Run once in PowerShell (no administrator rights needed):

```powershell
.\scripts\new-codesign-cert.ps1
```

The script prompts for a password and creates an RSA 4096 certificate valid for
10 years (change it with `-ValidYears`, or the publisher name with
`-Subject "CN=..."`):

| File | Contents | Use |
| --- | --- | --- |
| `certs\fleetctrl-codesign.pfx` | certificate **with private key** | signing; keep secret and back it up |
| `certs\fleetctrl-codesign.cer` | public certificate | distribute via GPO |

The `certs` directory is ignored by Git. Anyone who has the PFX file and its
password can sign files that your computers will trust, so store it in a
password manager or vault, not on shared drives.

### Signing a Local Build

Sign the EXE files **before** building the MSI, then sign the MSI itself:

```powershell
.\scripts\sign.ps1 .\bin\fleetctrl-client.exe .\bin\fleetctrl-ui.exe

wix build .\installer\installer.wxs ... -o .\bin\fleetctrl-client.msi

.\scripts\sign.ps1 .\bin\fleetctrl-client.msi
```

The script reads the password from the `CODESIGN_PFX_PASSWORD` environment
variable or prompts for it. Every signature is timestamped
(`timestamp.digicert.com`), so files signed while the certificate was valid stay
valid after it expires.

On the build machine `Get-AuthenticodeSignature` reports `UnknownError` because
it does not trust the certificate. On computers that received the certificate
via GPO the status is `Valid`.

### Signing in GitHub Actions

The `Build and Release` workflow signs the EXE and MSI files when these
repository secrets exist. Tagged releases require signing. Manual builds without
the secrets are unsigned.

| Secret | Value |
| --- | --- |
| `CODESIGN_PFX_BASE64` | the PFX file encoded as Base64 |
| `CODESIGN_PFX_PASSWORD` | the PFX password |

```powershell
gh secret set CODESIGN_PFX_BASE64 --body ([Convert]::ToBase64String([IO.File]::ReadAllBytes("certs\fleetctrl-codesign.pfx")))
gh secret set CODESIGN_PFX_PASSWORD
```

A release contains the signed `fleetctrl-client-<version>.msi` and the public
certificate `fleetctrl-codesign.cer`, which the workflow extracts from the PFX
secret. The certificate is the same file you import via GPO; it contains no
private key.

### Distributing the Certificate via GPO

In Group Policy Management, edit a GPO linked to the computers and open
**Computer Configuration → Policies → Windows Settings → Security Settings →
Public Key Policies**. Import `fleetctrl-codesign.cer` into both:

- **Trusted Root Certification Authorities**, so that the signature is valid;
- **Trusted Publishers**, so that the publisher is trusted.

After `gpupdate /force` on a client, check a signed file:

```powershell
Get-AuthenticodeSignature "C:\Program Files\fleetctrl\client.exe" | Format-List Status, SignerCertificate
```

Then create the antivirus exclusion by certificate or publisher. Not every
product supports that:

- **Microsoft Defender for Endpoint**: Microsoft Defender portal → Settings →
  Endpoints → Indicators → Certificates → add `fleetctrl-codesign.cer` with the
  *Allow* action.
- **Microsoft Defender Antivirus configured only via GPO** supports exclusions
  by path, extension, and process only, not by certificate.
- **Other antivirus products**: look for a trusted certificate or publisher
  exclusion in their management console.

Before the certificate expires, create a new one, add it to the GPO next to
the old one, and update the GitHub secrets.

## Installation

### Recommended MSI Installation

Open PowerShell as an administrator and run:

```powershell
msiexec /i .\bin\fleetctrl-client.msi
```

The installer works offline. You can omit both the key and the Hub URL, including
with `/qn`. Setup performs the following steps.

- installs the files in `C:\Program Files\fleetctrl`
- adds `fleetctrl.exe` to the system PATH for new terminals
- creates and starts the `fleetctrl-client` service
- configures the service to start automatically
- creates a **FleetCtrl** shortcut in the Start menu
- stores client data in `C:\ProgramData\fleetctrl`.

The service waits for enrollment before starting synchronization, heartbeats,
and updates. To enroll automatically on startup, pass both MSI properties.

```powershell
msiexec /i .\bin\fleetctrl-client.msi `
  /qn `
  ENROLL_TOKEN="<ENROLLMENT_TOKEN>" `
  SERVER_URL="https://fleetctrl.example.com"
```

### Silent installation with publisher trust

On a fresh install of a self-signed release, `TRUST_FLEETCTRL_PUBLISHER=1`
has the same effect as selecting the publisher checkbox. [Verify the MSI and
certificate](#installing-without-active-directory) first, then run in an
elevated PowerShell window.

```powershell
msiexec /i .\bin\fleetctrl-client.msi /qn TRUST_FLEETCTRL_PUBLISHER=1
```

You can also add this property to the enrollment command above. It grants
Windows trust to the signing certificate for all users on the computer.
Omit it to leave Windows trust unchanged. FleetCtrl updates work either way.
Upgrades and repairs ignore this property.

### Connecting a computer

Open **FleetCtrl** from the Start menu and choose **Continue as administrator**,
or open a new PowerShell window as a Windows administrator. The desktop app and
CLI use the same local service. Choose one of these commands.

```powershell
# Sign in to Hub using the browser
fleetctrl enroll --url "https://fleet.example.com"

# Use the saved address
fleetctrl enroll
fleetctrl enroll --key "<ENROLLMENT_KEY>"

# First unattended connection
fleetctrl enroll --url "https://fleet.example.com" --key "<ENROLLMENT_KEY>"

# Read a key from standard input
$env:FLEETCTRL_KEY | fleetctrl enroll --url "https://fleet.example.com" --key -
```

A bare Hub origin expands to `/api`. An explicit API path is preserved. Use HTTPS
in production. A key contains no server address. The CLI asks for the URL if
none is saved or supplied. Prefer standard input for automation since command
arguments can appear in process listings and shell history.

For browser approval, check the computer name and enter the displayed code
in Hub within ten minutes. Only the browser handles the administrator password.
The browser opens only when you select **Open browser**. For remote setup,
select **Copy approval link** or copy the URL printed by the CLI and open
it on a trusted device.
Press Ctrl+C or select **Cancel** to stop waiting. An active browser request
can be resumed with `fleetctrl enroll` after closing the terminal.

Enrollment preserves the machine key across retries. A registered computer
keeps its existing Hub and device ID during upgrades and reinstalls. To remove
this association, follow the explicit device data removal steps below.

If Hub no longer recognizes a computer, for example because it was deleted there,
the service pauses synchronization even though the computer still has its saved
credentials. FleetCtrl then asks to register it again. Use the desktop app or
`fleetctrl enroll` as for a first connection. A Hub outage does not trigger this.

### Manual Service-Only Installation

This option installs only the Windows service. It does not copy the desktop UI
or create a Start menu shortcut. Use the MSI package for a complete
installation.

In PowerShell running as an administrator:

```powershell
.\bin\fleetctrl-client.exe install `
  --token "<ENROLLMENT_TOKEN>" `
  --url "https://fleetctrl.example.com"
```

The service copies its executable to `C:\Program Files\fleetctrl\client.exe`.
Both flags are optional. To connect later, run `.\bin\fleetctrl-client.exe enroll`
with the same options as the MSI-installed CLI.

## Verifying the Installation

Check the service status:

```powershell
Get-Service fleetctrl-client
```

Check the installed files:

```powershell
Get-Item "C:\Program Files\fleetctrl\client.exe"
Get-Item "C:\Program Files\fleetctrl\fleetctrl-ui.exe"
```

Launch the desktop application from the Start menu or directly:

```powershell
& "C:\Program Files\fleetctrl\fleetctrl-ui.exe"
```

The UI displays service availability, the most recent synchronization, and the
status of applications assigned to the device. It communicates with the
service only locally through a secure named pipe.

## Updating

Build the MSI package with a higher version number and run it in the same way as
for the initial installation:

```powershell
msiexec /i .\bin\fleetctrl-client.msi
```

The installer automatically replaces the previous version.

### Automatic Updates

The installed service and downloaded MSI must both have SHA-256 Authenticode signatures matching the exact certificate embedded in the installed service. The updater requires a currently valid code-signing leaf even for timestamped files. CA-issued certificates also require Windows trust. An unsigned development build or a certificate rotation requires a separately verified installation. The updater checks the staged client version against the version offered by the Hub.

The service reports download, installation and failure details at `POST /client/status`. After a restart it confirms the running version on the first successful Hub request. Older hubs can ignore these reports.


The service installs the active client version from the hub. Upload MSI packages
only; the service refuses an EXE file.

The package is saved as `C:\ProgramData\fleetctrl\updates\fleetctrl-client.msi`
and verified by its SHA-256 hash. Only SYSTEM and administrators can write to
that folder. If your antivirus product cannot allow FleetCtrl by certificate
(see [Code Signing](#distributing-the-certificate-via-gpo)), create the exclusion
for this path in its central management.

A failed update must not break the running version:

1. The service unpacks the package next to it and starts the new `client.exe`
   twice, 15 seconds apart. If it is blocked or removed, nothing is installed.
2. A copy of the current client installs the package. The installer removes the
   old version only after the new service has started, and otherwise rolls back.
3. The copy then watches the service for 10 minutes. If it does not run for a
   minute, or `client.exe` disappears, it puts the previous client back. Windows
   may then list the new version under **Installed apps**, while the hub shows
   the version that is really running.

If an update fails, for example because antivirus software blocks it, the
service waits 15 minutes before the next attempt and doubles the delay each time
up to 24 hours. A different package is tried right away. To retry the same one
immediately, run in PowerShell as an administrator:

```powershell
Stop-Service fleetctrl-client
Remove-Item "C:\ProgramData\fleetctrl\updates\attempt.json"
Start-Service fleetctrl-client
```

The reason of the failure is in `C:\Program Files\fleetctrl\client.log` and, if
the installation started, in `C:\ProgramData\fleetctrl\logs`: `update-guard.log`
and `update-<time>.log`.

## Uninstallation

### MSI Installation

Use **Installed apps** in Windows or run:

```powershell
msiexec /x .\bin\fleetctrl-client.msi
```

For an unattended uninstallation:

```powershell
msiexec /x .\bin\fleetctrl-client.msi /qn
```

By default, the device identity is preserved so that the client can reconnect
to the same record after a future installation. To remove all device data:

```powershell
msiexec /x .\bin\fleetctrl-client.msi /qn PRESERVE_DEVICE_DATA=0
```

### Manually Installed Service

In PowerShell running as an administrator:

```powershell
& "C:\Program Files\fleetctrl\client.exe" remove
```

To also remove the device identity:

```powershell
& "C:\Program Files\fleetctrl\client.exe" remove --delete-device-id
```

## Logs and Troubleshooting

Service log:

```text
C:\Program Files\fleetctrl\client.log
```

For installation and enrollment problems, check the following.

1. Make sure PowerShell is running as an administrator.
2. For enrollment, make sure the Hub URL is accessible from the target computer.
3. If using a key, check that it is still valid.
4. For MSI installation logs, add `/l*v .\fleetctrl-install.log` to the install command.
5. If the UI does not start, make sure Microsoft Edge WebView2 Runtime is
   installed.
