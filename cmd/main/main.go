package main

import (
	"KiskaLE/RustDesk-ID/internal/apps"
	"KiskaLE/RustDesk-ID/internal/auth"
	"KiskaLE/RustDesk-ID/internal/auth/enrollment"
	consts "KiskaLE/RustDesk-ID/internal/const"
	"KiskaLE/RustDesk-ID/internal/database"
	"KiskaLE/RustDesk-ID/internal/ipc/protocol"
	ipcserver "KiskaLE/RustDesk-ID/internal/ipc/server"
	"KiskaLE/RustDesk-ID/internal/manager"
	"KiskaLE/RustDesk-ID/internal/publisher"
	"KiskaLE/RustDesk-ID/internal/service"
	synccoordinator "KiskaLE/RustDesk-ID/internal/sync"
	"KiskaLE/RustDesk-ID/internal/updater"
	"KiskaLE/RustDesk-ID/internal/utils"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

type serviceHandler struct{}

func (s *serviceHandler) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	changes <- running
	done := make(chan error, 1)
	go func() { done <- runService(ctx) }()
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- running
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		case err := <-done:
			utils.Errorf("Service stopped: %v", err)
			return false, 1
		}
	}
}

func runService(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := database.Init(); err != nil {
		return err
	}
	defer database.Close()
	controller, err := auth.NewEnrollment(ctx)
	if err != nil {
		return err
	}
	handler := &protocol.Handler{Repository: database.DefaultRepository(), Enrollment: controller}
	stopped := make(chan error, 2)
	for _, pipe := range []*ipcserver.Server{ipcserver.New(handler), ipcserver.NewAdmin(handler)} {
		go func() { stopped <- pipe.Serve(ctx) }()
	}
	go manageDevice(ctx, handler, controller)
	select {
	case <-ctx.Done():
		return nil
	case err := <-stopped:
		return err
	}
}

// manageDevice runs the managed services while this computer is registered. If
// Hub stops recognizing it, they stop until it is registered again.
func manageDevice(ctx context.Context, handler *protocol.Handler, controller *enrollment.Controller) {
	var tokens auth.Tokens
	select {
	case <-ctx.Done():
		return
	case result := <-controller.Ready():
		tokens = result.Tokens
	}
	for {
		serverURL, session, err := openSession(ctx, controller, tokens)
		if err != nil {
			return
		}
		runManagedServices(ctx, handler, controller, serverURL, session)
		if ctx.Err() != nil {
			return
		}
		tokens = auth.Tokens{}
	}
}

func saveSession(tokens auth.Tokens) error {
	err := auth.SaveRefershToken(tokens.RefreshToken, consts.ProgramDataDir+"/tokens", "refresh_token.txt")
	if err != nil {
		utils.Errorf("Failed to save refresh token: %v", err)
	}
	return err
}

// openSession returns the session of a new enrollment, or restores the one of
// the saved identity without consuming another key. If Hub does not know that
// identity, the user is asked to register again. Checks continue meanwhile, so
// that computers return by themselves after a Hub restored from a backup.
func openSession(ctx context.Context, controller *enrollment.Controller, tokens auth.Tokens) (string, auth.Tokens, error) {
	for delay := 5 * time.Second; tokens.AccessToken == ""; delay = min(delay*2, 15*time.Minute) {
		if !controller.Active() {
			serverURL := controller.Status().ServerURL
			restored, err := auth.NewAuthService(serverURL).RestoreSession()
			switch {
			case err == nil:
				if controller.Restore(serverURL) {
					if saveSession(restored) == nil {
						if err := (auth.MachineStore{}).ClearPending(); err != nil {
							utils.Errorf("Cannot clear pending enrollment: %v", err)
						}
					}
					return serverURL, restored, nil
				}
			case errors.Is(err, auth.ErrNotRegistered):
				controller.Reject()
				if err := auth.ClearRefreshToken(); err != nil {
					utils.Errorf("Cannot remove the rejected session: %v", err)
				}
				utils.Infof("Hub does not recognize this device. Register it again in FleetCtrl or with fleetctrl enroll. Next check in %v", delay)
			default:
				utils.Infof("Waiting for Hub to verify the existing device, retrying in %v: %v", delay, err)
			}
		}
		select {
		case <-ctx.Done():
			return "", auth.Tokens{}, ctx.Err()
		case result := <-controller.Ready():
			tokens = result.Tokens
		case <-time.After(delay):
		}
	}
	return controller.Status().ServerURL, tokens, nil
}

// runManagedServices returns when ctx ends or Hub stops recognizing the device.
func runManagedServices(parent context.Context, handler *protocol.Handler, controller *enrollment.Controller, serverURL string, tokens auth.Tokens) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	as := auth.NewAuthService(serverURL)
	ms := service.NewMainService(as, serverURL, nil)
	ms.Tokens = &tokens
	auth.InitHTTPClient(as, ms.Tokens, func(nt auth.Tokens) { saveSession(nt) }, func() {
		utils.Error("Hub no longer recognizes this device, stopping synchronization")
		controller.Reject()
		cancel()
	})
	updater.InitUpdater(serverURL)
	coordinator := synccoordinator.NewCoordinator(ctx, handler.Repository, ms.RunSync)
	handler.EnableSync(coordinator)
	var loops sync.WaitGroup
	loops.Go(func() { ms.StartHeartbeatLoop(ctx) })
	loops.Go(func() { ms.StartComputerSyncLoop(ctx, coordinator) })
	loops.Go(func() { ms.StartTaskLoop(ctx, coordinator) })
	loops.Go(func() { ms.StartEventLoop(ctx) })
	loops.Go(func() { ms.StartApplicationSyncLoop(ctx, coordinator) })
	go ensureWingetInstalled(ctx)
	<-ctx.Done()
	if parent.Err() != nil {
		return
	}
	// The next session must not overlap with work of this one.
	handler.EnableSync(nil)
	loops.Wait()
	coordinator.Wait()
}

type logWriter struct {
	path string
}

func configureInstallerCommandLogging(explicitPath string) (string, error) {
	logPath := strings.TrimSpace(explicitPath)
	if logPath == "" {
		logPath = filepath.Join(os.TempDir(), "FleetCtrlInstaller.log")
	}

	if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
		return "", fmt.Errorf("failed to create installer log directory: %w", err)
	}

	log.SetOutput(io.MultiWriter(os.Stderr, logWriter{path: logPath}))
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Printf("FleetCtrl installer command log: %s", logPath)

	return logPath, nil
}

func (w logWriter) Write(p []byte) (n int, err error) {
	// Check if rotation is needed
	if info, err := os.Stat(w.path); err == nil {
		if info.Size() > consts.MaxLogSize {
			oldPath := w.path + ".old"
			_ = os.Remove(oldPath)         // Ignore error if not exists
			_ = os.Rename(w.path, oldPath) // Ignore error if file is open elsewhere, just don't rotate this time
		}
	}

	// Try to open the file with a small retry logic for transient locks
	var f *os.File
	for i := 0; i < 3; i++ {
		f, err = os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	if err != nil {
		// If we still can't open it (e.g. hard lock), return len(p) to prevent pipe break
		return len(p), nil
	}
	defer f.Close()
	return f.Write(p)
}

func logInstallerExecutionContext(commandName string, serverURL string, isMSI bool) {
	exePath, exeErr := os.Executable()
	if exeErr != nil {
		exePath = fmt.Sprintf("<error: %v>", exeErr)
	}

	cwd, cwdErr := os.Getwd()
	if cwdErr != nil {
		cwd = fmt.Sprintf("<error: %v>", cwdErr)
	}

	username := "<unknown>"
	userSID := "<unknown>"
	if currentUser, err := user.Current(); err == nil {
		if strings.TrimSpace(currentUser.Username) != "" {
			username = currentUser.Username
		}
		if strings.TrimSpace(currentUser.Uid) != "" {
			userSID = currentUser.Uid
		}
	} else {
		username = fmt.Sprintf("<error: %v>", err)
		userSID = fmt.Sprintf("<error: %v>", err)
	}

	elevated := false
	if token := windows.GetCurrentProcessToken(); token != 0 {
		elevated = token.IsElevated()
	}

	log.Printf("Installer context: command=%s isMSI=%v exe=%s cwd=%s", commandName, isMSI, exePath, cwd)
	log.Printf("Installer context: user=%s sid=%s elevated=%v temp=%s", username, userSID, elevated, os.TempDir())
	log.Printf("Installer context: USERNAME=%q USERDOMAIN=%q TEMP=%q TMP=%q SYSTEMROOT=%q", os.Getenv("USERNAME"), os.Getenv("USERDOMAIN"), os.Getenv("TEMP"), os.Getenv("TMP"), os.Getenv("SystemRoot"))
	log.Printf("Installer context: server URL provided=%t", strings.TrimSpace(serverURL) != "")
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "verify-update":
			if len(os.Args) != 3 {
				log.Fatal("usage: verify-update <msi>")
			}
			if err := updater.VerifyPublisher(os.Args[2]); err != nil {
				log.Fatal(err)
			}
			return
		case "trust-publisher":
			if len(os.Args) != 3 {
				log.Fatal("expected installer certificate fingerprint")
			}
			if err := publisher.TrustMachine(os.Args[2]); err != nil {
				log.Fatal(err)
			}
			return
		case "enroll":
			if err := enrollCommand(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "install":
			installCmd := flag.NewFlagSet("install", flag.ExitOnError)
			enrollToken := installCmd.String("token", "", "Enrollment token")
			serverURL := installCmd.String("url", "", "Server URL")
			isMSI := installCmd.Bool("msi", false, "Installed via MSI")
			installerLog := installCmd.String("installer-log", "", "Installer log file path")

			err := installCmd.Parse(os.Args[2:])
			if err != nil {
				log.Fatal(err)
			}

			logPath, err := configureInstallerCommandLogging(*installerLog)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Failed to initialize installer logging: %v\n", err)
				os.Exit(1)
			}

			logInstallerExecutionContext("install", *serverURL, *isMSI)

			err = manager.InstallService(*enrollToken, *serverURL, *isMSI)
			if err != nil {
				log.Fatalf("install failed. Error: %v", err)
			}
			log.Printf("Install command completed successfully. Log: %s", logPath)
			return
		case "remove":
			removeCmd := flag.NewFlagSet("remove", flag.ExitOnError)
			installerLog := removeCmd.String("installer-log", "", "Installer log file path")
			deleteDeviceID := removeCmd.Bool("delete-device-id", false, "Delete the persisted DeviceID from registry")

			err := removeCmd.Parse(os.Args[2:])
			if err != nil {
				log.Fatal(err)
			}

			logPath, err := configureInstallerCommandLogging(*installerLog)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Failed to initialize installer logging: %v\n", err)
				os.Exit(1)
			}

			logInstallerExecutionContext("remove", "", false)

			err = manager.RemoveService(!*deleteDeviceID)
			if err != nil {
				log.Fatalf("remove failed. See log: %s. Error: %v", logPath, err)
			}
			log.Printf("Remove command completed successfully. Log: %s", logPath)
			return
		case updater.VersionCommand:
			fmt.Println(consts.Version)
			return
		case updater.GuardCommand:
			guardCmd := flag.NewFlagSet(updater.GuardCommand, flag.ExitOnError)
			packagePath := guardCmd.String("package", "", "MSI package to install")
			target := guardCmd.String("target", "", "Installed client.exe")
			if err := guardCmd.Parse(os.Args[2:]); err != nil {
				log.Fatal(err)
			}
			if *packagePath == "" || *target == "" {
				log.Fatal("--package and --target are required")
			}
			if _, err := configureInstallerCommandLogging(filepath.Join(consts.ProgramDataDir, "logs", "update-guard.log")); err != nil {
				log.Fatal(err)
			}
			if err := updater.Guard(*packagePath, *target); err != nil {
				log.Fatalf("Update failed: %v", err)
			}
			log.Printf("Update finished, the service is running")
			return
		case "update":
			updateCmd := flag.NewFlagSet("update", flag.ExitOnError)
			isMSI := updateCmd.Bool("msi", false, "Update triggered by MSI upgrade (binary already replaced)")
			installerLog := updateCmd.String("installer-log", "", "Installer log file path")

			err := updateCmd.Parse(os.Args[2:])
			if err != nil {
				log.Fatal(err)
			}

			logPath, err := configureInstallerCommandLogging(*installerLog)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Failed to initialize installer logging: %v\n", err)
				os.Exit(1)
			}

			logInstallerExecutionContext("update", "", *isMSI)

			err = manager.UpdateService(*isMSI)
			if err != nil {
				log.Fatalf("update failed. See log: %s. Error: %v", logPath, err)
			}
			log.Printf("Update command completed successfully. Log: %s", logPath)
			return
		}
	}

	// redirect logger output to a custom writer that opens/closes the file for each write
	logPath := filepath.Join(consts.InstallDir(), "client.log")
	log.SetOutput(logWriter{path: logPath})

	// set format (date, time, file:line)
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	utils.Infof("Starting fleetctrl-client version %s...", consts.Version)

	if !consts.Production {
		log.Fatal(runService(context.Background()))
	}

	if err := svc.Run(consts.ServiceName, &serviceHandler{}); err != nil {
		log.Fatalf("service error: %v", err)
	}
}

// ensureWingetInstalled installs winget when it is missing, so winget apps can be
// installed as soon as they are assigned. Application sync also installs it on demand.
func ensureWingetInstalled(ctx context.Context) {
	if _, err := apps.EnsureWinget(ctx); err != nil {
		utils.Errorf("winget is not available: %v", err)
	}
}
