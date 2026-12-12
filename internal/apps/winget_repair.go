package apps

import (
	"KiskaLE/RustDesk-ID/internal/utils"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// winget fails with 0x8a15005e ("The server certificate did not match any of the
// expected values") when the Microsoft Store source serves a certificate that winget
// does not pin, for example because an old winget pins certificates the Store has since
// replaced. A newer winget fixes it, so the service repairs winget and runs the
// command once more.
const (
	wingetErrNoApplicableUpdate        = 0x8a15002b
	wingetErrPinnedCertificateMismatch = 0x8a15005e
	wingetBypassPinningSetting         = "BypassCertificatePinningForMicrosoftStore"
	wingetAppInstallerID               = "Microsoft.AppInstaller"
	wingetRepairTimeout                = 45 * time.Minute
	wingetRepairRetryAfter             = 6 * time.Hour
)

// execWingetFunc is replaced in tests.
var execWingetFunc = execWinget

type wingetRepairer struct {
	mu          sync.Mutex
	running     chan struct{} // closed when the running repair ends; nil when none runs
	lastErr     error
	lastAttempt time.Time
	now         func() time.Time
	run         func(context.Context) error
}

var defaultWingetRepairer = &wingetRepairer{now: time.Now, run: repairWinget}

// repair repairs winget and returns nil when it is repaired. Only one repair runs at a
// time and it outlives ctx. After a repair, failed or not, the next one starts no
// sooner than wingetRepairRetryAfter: when the error stays after a repair, another
// repair would not help either.
func (r *wingetRepairer) repair(ctx context.Context) error {
	done, err := r.start()
	if err != nil {
		return err
	}

	select {
	case <-done:
	case <-ctx.Done():
		return fmt.Errorf("the winget repair is still running: %w", ctx.Err())
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastErr
}

func (r *wingetRepairer) start() (<-chan struct{}, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.running != nil {
		return r.running, nil
	}
	if !r.lastAttempt.IsZero() {
		if next := r.lastAttempt.Add(wingetRepairRetryAfter); r.now().Before(next) {
			if r.lastErr != nil {
				return nil, fmt.Errorf("repairing winget failed at %s (%v), next attempt after %s",
					r.lastAttempt.Format(time.RFC3339), r.lastErr, next.Format(time.RFC3339))
			}
			return nil, fmt.Errorf("winget was repaired at %s already, next repair after %s",
				r.lastAttempt.Format(time.RFC3339), next.Format(time.RFC3339))
		}
	}

	done := make(chan struct{})
	r.running = done
	r.lastAttempt = r.now()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), wingetRepairTimeout)
		defer cancel()

		err := r.run(ctx)
		if err != nil {
			utils.Errorf("Failed to repair winget: %v", err)
		} else {
			utils.Info("winget repaired")
		}

		r.mu.Lock()
		r.lastErr = err
		r.running = nil
		r.mu.Unlock()
		close(done)
	}()

	return done, nil
}

// repairWinget makes winget upgrade itself with certificate pinning for the Microsoft
// Store turned off for the time of the upgrade. When the upgrade fails, for example
// because winget running as LocalSystem does not find App Installer installed, it
// reinstalls winget from GitHub instead.
func repairWinget(ctx context.Context) error {
	upgradeErr, disableErr := upgradeWingetBypassingPinning(ctx)

	var reinstallErr error
	if upgradeErr != nil {
		utils.Errorf("winget did not upgrade itself, reinstalling it from GitHub: %v", upgradeErr)
		if err := installWingetFunc(ctx); err != nil {
			reinstallErr = fmt.Errorf("winget did not upgrade itself (%v) and reinstalling it failed: %v", upgradeErr, err)
		}
	}
	return errors.Join(reinstallErr, disableErr)
}

// upgradeWingetBypassingPinning enables BypassCertificatePinningForMicrosoftStore,
// upgrades Microsoft.AppInstaller and disables the setting again.
func upgradeWingetBypassingPinning(ctx context.Context) (upgradeErr, disableErr error) {
	utils.Info("Upgrading winget with certificate pinning for the Microsoft Store turned off...")

	if output, err := execWingetFunc(ctx, "settings", "--enable", wingetBypassPinningSetting); err != nil {
		return fmt.Errorf("failed to enable %s: %v (output: %s)", wingetBypassPinningSetting, err, strings.TrimSpace(string(output))), nil
	}

	upgradeErr = upgradeAppInstaller(ctx)

	// The bypass must not stay on, so it is disabled even when ctx has ended.
	disableCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if output, err := execWingetFunc(disableCtx, "settings", "--disable", wingetBypassPinningSetting); err != nil {
		disableErr = fmt.Errorf("failed to disable %s again: %v (output: %s)", wingetBypassPinningSetting, err, strings.TrimSpace(string(output)))
	}
	return upgradeErr, disableErr
}

func upgradeAppInstaller(ctx context.Context) error {
	before := installedWingetVersion()

	output, err := execWingetFunc(ctx,
		"upgrade",
		"--id", wingetAppInstallerID,
		"--exact",
		"--silent",
		"--accept-source-agreements",
		"--accept-package-agreements",
		"--disable-interactivity",
	)
	if err == nil {
		return nil
	}
	if code, ok := wingetExitCode(err); ok && code == wingetErrNoApplicableUpdate {
		utils.Info("winget is up to date already")
		return nil
	}
	// winget is closed when its own package is replaced, so it can fail and still
	// have upgraded.
	if after := installedWingetVersion(); before != "" && after != "" && CompareVersions(after, before) > 0 {
		return nil
	}
	return fmt.Errorf("winget upgrade %s failed: %v (output: %s)", wingetAppInstallerID, err, strings.TrimSpace(string(output)))
}

func installedWingetVersion() string {
	wingetPath, err := findWingetFunc()
	if err != nil {
		return ""
	}
	return wingetPackageVersion(wingetPath)
}

// isPinnedCertificateMismatch reports whether a winget command failed with 0x8a15005e,
// as its exit code or as the error of one of the sources it searched.
func isPinnedCertificateMismatch(output []byte, err error) bool {
	if err == nil {
		return false
	}
	if code, ok := wingetExitCode(err); ok && code == wingetErrPinnedCertificateMismatch {
		return true
	}
	return strings.Contains(strings.ToLower(string(output)), "0x8a15005e")
}

// wingetExitCode returns the exit code of a winget process, an HRESULT such as
// 0x8a15002b.
func wingetExitCode(err error) (uint32, bool) {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return uint32(exitErr.ExitCode()), true
	}
	return 0, false
}
