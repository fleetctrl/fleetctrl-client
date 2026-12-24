package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	consts "KiskaLE/RustDesk-ID/internal/const"
	"KiskaLE/RustDesk-ID/internal/utils"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	// GuardCommand is the command of client.exe that runs Guard.
	GuardCommand = "guard-update"
	// VersionCommand prints the version. It also proves that the computer lets
	// the program run.
	VersionCommand = "version"

	previousName = "previous.exe"
	stagedName   = "staged"
	cliName      = "fleetctrl.exe"
)

// installGuarded installs the package without risking the running version. It
// first checks that the new client can run at all and then leaves the rest to
// a copy of this program, which outlives the service and restores itself if
// the new version does not work.
func installGuarded(msiPath, newVersion string) error {
	if err := VerifyPublisher(msiPath); err != nil {
		return err
	}
	dir := filepath.Dir(msiPath)
	if err := checkPackage(msiPath, filepath.Join(dir, stagedName), newVersion, 15*time.Second); err != nil {
		return fmt.Errorf("the new version cannot run on this computer, keeping the current one: %w", err)
	}
	current, err := os.Executable()
	if err != nil {
		return err
	}
	previous := filepath.Join(dir, previousName)
	if err := copyFile(current, previous); err != nil {
		return fmt.Errorf("back up the current version: %w", err)
	}
	utils.Infof("Installing version %s", newVersion)
	cmd := exec.Command(previous, GuardCommand, "--package", msiPath, "--target", current)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	// A successful installation stops this service, so only failures return here.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("installation failed, see %s: %w", filepath.Join(consts.ProgramDataDir, "logs"), err)
	}
	return nil
}

// checkPackage unpacks the package next to it and starts the new client twice,
// because antivirus software can remove a file some time after it was scanned.
func checkPackage(msiPath, staged, expected string, pause time.Duration) error {
	defer os.RemoveAll(staged)
	if err := msiexec(fmt.Sprintf(`/a "%s" /qn TARGETDIR="%s"`, msiPath, staged)); err != nil {
		return fmt.Errorf("unpack: %w", err)
	}
	client := ""
	err := filepath.WalkDir(staged, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Name() == consts.TargetExeName {
			client = path
		}
		return err
	})
	if err != nil {
		return err
	}
	if client == "" {
		return fmt.Errorf("%s is missing, antivirus software may have removed it", consts.TargetExeName)
	}
	for i := range 2 {
		if i > 0 {
			time.Sleep(pause)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		output, err := exec.CommandContext(ctx, client, VersionCommand).Output()
		cancel()
		if err == nil && string(bytes.TrimSpace(output)) != expected {
			return fmt.Errorf("package version does not match %s", expected)
		}
		if err != nil {
			return fmt.Errorf("start %s: %w %s", consts.TargetExeName, err, bytes.TrimSpace(output))
		}
	}
	return nil
}

// Guard installs the package and watches the service afterwards. It runs in a
// copy of the previous client.
func Guard(msiPath, target string) error {
	if err := VerifyPublisher(msiPath); err != nil {
		return err
	}
	previous, err := os.Executable()
	if err != nil {
		return err
	}
	logPath := filepath.Join(consts.ProgramDataDir, "logs", fmt.Sprintf("update-%s.log", time.Now().Format("20060102-150405")))
	installErr := windowsService{}.stop()
	if installErr == nil {
		installErr = msiexec(installArgs(msiPath, filepath.Dir(target), logPath))
	}
	if installErr == nil && sameContent(previous, target) {
		// Windows Installer already has this package registered from an attempt
		// that ended with restoring the previous client.
		installErr = msiexec(installArgs(msiPath, filepath.Dir(target), logPath) + " REINSTALL=ALL")
	}
	if installErr != nil {
		utils.Errorf("Installation failed (log: %s): %v", logPath, installErr)
	}
	w := watcher{service: windowsService{}, previous: previous, target: target, interval: 10 * time.Second, checks: 60, tolerance: 6}
	return errors.Join(installErr, w.run())
}

func installArgs(msiPath, installDir, logPath string) string {
	return fmt.Sprintf(`/i "%s" /qn /norestart /l*v+ "%s" INSTALLDIR="%s"`, msiPath, logPath, installDir)
}

// msiexec parses its command line itself and does not understand Go's
// per-argument escaping, so args are passed verbatim.
func msiexec(args string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "msiexec")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: "msiexec " + args}
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == int(windows.ERROR_SUCCESS_REBOOT_REQUIRED) {
		return nil
	}
	return err
}

var errNoService = errors.New("the service does not exist")

type service interface {
	// stopped returns errNoService if the client was uninstalled.
	stopped() (bool, error)
	start() error
}

// watcher makes sure that some version of the service keeps running.
type watcher struct {
	service          service
	previous, target string
	interval         time.Duration
	checks           int // how many times to check a working service
	tolerance        int // failed checks in a row before restoring
}

func (w watcher) run() error {
	failures := 0
	for range w.checks {
		time.Sleep(w.interval)
		stopped, err := w.service.stopped()
		if errors.Is(err, errNoService) {
			return nil
		}
		_, fileErr := os.Stat(w.target)
		if err == nil && !stopped && fileErr == nil {
			failures = 0
			continue
		}
		failures++
		utils.Errorf("The service is not working after the update (%d/%d): %v", failures, w.tolerance, errors.Join(err, fileErr))
		if failures < w.tolerance {
			if err == nil && stopped && fileErr == nil {
				if err := w.service.start(); err != nil {
					utils.Errorf("Start the service: %v", err)
				}
			}
			continue
		}
		if err := copyFile(w.previous, w.target); err != nil {
			return fmt.Errorf("restore the previous version: %w", err)
		}
		// The command-line tool is the same program.
		if err := copyFile(w.previous, filepath.Join(filepath.Dir(w.target), cliName)); err != nil {
			utils.Errorf("Restore %s: %v", cliName, err)
		}
		if err := w.service.start(); err != nil {
			return fmt.Errorf("start the previous version: %w", err)
		}
		return errors.New("the new version did not work, the previous one was restored")
	}
	return nil
}

type windowsService struct{}

func (windowsService) open(use func(*mgr.Service) error) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	s, err := manager.OpenService(consts.ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return errNoService
	}
	if err != nil {
		return err
	}
	defer s.Close()
	return use(s)
}

func (w windowsService) stopped() (stopped bool, err error) {
	err = w.open(func(s *mgr.Service) error {
		status, err := s.Query()
		stopped = status.State == svc.Stopped
		return err
	})
	return stopped, err
}

// stop also waits for the process to exit. The service is reported as stopped a
// moment earlier, and until then Windows Installer would postpone replacing the
// program until the next restart of the computer.
func (w windowsService) stop() error {
	return w.open(func(s *mgr.Service) error {
		status, err := s.Query()
		if err != nil || status.State == svc.Stopped {
			return err
		}
		process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, status.ProcessId)
		if err != nil {
			return fmt.Errorf("open the service process: %w", err)
		}
		defer windows.CloseHandle(process)
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop the service: %w", err)
		}
		event, err := windows.WaitForSingleObject(process, uint32((2 * time.Minute).Milliseconds()))
		if err != nil {
			return err
		}
		if event != windows.WAIT_OBJECT_0 {
			return errors.New("the service did not stop within 2 minutes")
		}
		return nil
	})
}

func (w windowsService) start() error {
	err := w.open(func(s *mgr.Service) error { return s.Start() })
	if errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return nil
	}
	return err
}

// copyFile replaces target only after the whole source was copied. A running
// program cannot be overwritten, but it can be renamed.
func copyFile(source, target string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	partial := target + ".new"
	out, err := os.OpenFile(partial, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if err := errors.Join(err, out.Close()); err != nil {
		os.Remove(partial)
		return err
	}
	if err := os.Rename(partial, target); err != nil {
		old := target + ".old"
		_ = os.Remove(old)
		if moveErr := os.Rename(target, old); moveErr != nil {
			os.Remove(partial)
			return err
		}
		return os.Rename(partial, target)
	}
	return nil
}

func sameContent(a, b string) bool {
	sum := func(path string) (result [sha256.Size]byte, err error) {
		data, err := os.ReadFile(path)
		return sha256.Sum256(data), err
	}
	first, err := sum(a)
	if err != nil {
		return false
	}
	second, err := sum(b)
	return err == nil && first == second
}
