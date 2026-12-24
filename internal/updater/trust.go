package updater

import (
	"KiskaLE/RustDesk-ID/internal/publisher"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

func VerifyPublisher(msi string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	selfSigned, err := publisher.Verify(self, msi)
	if err != nil || selfSigned {
		return err
	}
	// CA-issued releases must additionally pass Windows trust policy.
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	const verify = `
$ErrorActionPreference = 'Stop'
$self = Get-AuthenticodeSignature -LiteralPath $env:FLEET_SELF
$package = Get-AuthenticodeSignature -LiteralPath $env:FLEET_MSI
if ($self.Status -ne 'Valid' -or $package.Status -ne 'Valid' -or
    $self.SignerCertificate.GetRawCertDataString() -cne $package.SignerCertificate.GetRawCertDataString()) { exit 1 }
`
	cmd := exec.CommandContext(ctx, filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", verify)
	cmd.Env = append(os.Environ(), "FLEET_SELF="+self, "FLEET_MSI="+msi)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("cannot verify trusted FleetCtrl MSI publisher: %w", err)
	}
	return nil
}
