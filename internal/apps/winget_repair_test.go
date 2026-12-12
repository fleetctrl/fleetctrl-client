package apps

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pinnedCertificateOutput = "Failed when searching source: msstore\n" +
	"An unexpected error occurred while executing the command:\n" +
	"0x8a15005e : The server certificate did not match any of the expected values."

// wingetExecRecorder stands in for winget: it records each command and answers it
// with respond.
type wingetExecRecorder struct {
	mu      sync.Mutex
	calls   []string
	respond func(call int, args []string) ([]byte, error)
}

func stubWingetExec(t *testing.T, respond func(call int, args []string) ([]byte, error)) *wingetExecRecorder {
	t.Helper()
	rec := &wingetExecRecorder{respond: respond}
	orig := execWingetFunc
	execWingetFunc = func(_ context.Context, args ...string) ([]byte, error) {
		rec.mu.Lock()
		call := len(rec.calls)
		rec.calls = append(rec.calls, strings.Join(args, " "))
		rec.mu.Unlock()
		return rec.respond(call, args)
	}
	t.Cleanup(func() { execWingetFunc = orig })
	return rec
}

func (rec *wingetExecRecorder) commands() []string {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return append([]string(nil), rec.calls...)
}

func stubWingetRepairer(t *testing.T, run func(context.Context) error) {
	t.Helper()
	orig := defaultWingetRepairer
	defaultWingetRepairer = &wingetRepairer{now: time.Now, run: run}
	t.Cleanup(func() { defaultWingetRepairer = orig })
}

func TestIsPinnedCertificateMismatch(t *testing.T) {
	assert.False(t, isPinnedCertificateMismatch([]byte(pinnedCertificateOutput), nil))
	assert.True(t, isPinnedCertificateMismatch([]byte(pinnedCertificateOutput), errors.New("exit status 1")))
	assert.False(t, isPinnedCertificateMismatch([]byte("No package found matching input criteria."), errors.New("exit status 1")))

	// winget exits with the HRESULT; -1978335138 is 0x8a15005e as a signed 32-bit number.
	err := exec.Command("cmd.exe", "/c", "exit", "-1978335138").Run()
	require.Error(t, err)
	code, ok := wingetExitCode(err)
	require.True(t, ok)
	assert.EqualValues(t, wingetErrPinnedCertificateMismatch, code)
	assert.True(t, isPinnedCertificateMismatch(nil, err))
}

func TestRunWingetCommandRepairsAndRetries(t *testing.T) {
	rec := stubWingetExec(t, func(call int, _ []string) ([]byte, error) {
		if call == 0 {
			return []byte(pinnedCertificateOutput), errors.New("exit status 1")
		}
		return []byte("Successfully installed"), nil
	})
	var repairs int32
	stubWingetRepairer(t, func(context.Context) error { atomic.AddInt32(&repairs, 1); return nil })

	output, err := runWingetCommand(context.Background(), "install", "--id", "Vendor.App")
	require.NoError(t, err)
	assert.Equal(t, "Successfully installed", string(output))
	assert.EqualValues(t, 1, atomic.LoadInt32(&repairs))
	assert.Equal(t, []string{"install --id Vendor.App", "install --id Vendor.App"}, rec.commands())
}

func TestRunWingetCommandReturnsTheErrorWhenTheRepairFails(t *testing.T) {
	rec := stubWingetExec(t, func(int, []string) ([]byte, error) {
		return []byte(pinnedCertificateOutput), errors.New("exit status 1")
	})
	stubWingetRepairer(t, func(context.Context) error { return errors.New("dism failed") })

	output, err := runWingetCommand(context.Background(), "install", "--id", "Vendor.App")
	require.EqualError(t, err, "exit status 1")
	assert.Equal(t, pinnedCertificateOutput, string(output))
	assert.Len(t, rec.commands(), 1)
}

func TestRunWingetCommandRepairsOnlyForTheCertificateError(t *testing.T) {
	rec := stubWingetExec(t, func(int, []string) ([]byte, error) {
		return []byte("No package found matching input criteria."), errors.New("exit status 1")
	})
	var repairs int32
	stubWingetRepairer(t, func(context.Context) error { atomic.AddInt32(&repairs, 1); return nil })

	_, err := runWingetCommand(context.Background(), "install", "--id", "Vendor.App")
	require.Error(t, err)
	assert.Zero(t, atomic.LoadInt32(&repairs))
	assert.Len(t, rec.commands(), 1)
}

func TestWingetRepairerWaitsBeforeRepairingAgain(t *testing.T) {
	var repairs int32
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	r := &wingetRepairer{
		now: func() time.Time { return now },
		run: func(context.Context) error { atomic.AddInt32(&repairs, 1); return nil },
	}

	require.NoError(t, r.repair(context.Background()))

	// The error came back after a repair that worked: another one would not help.
	require.ErrorContains(t, r.repair(context.Background()), "next repair after")
	assert.EqualValues(t, 1, atomic.LoadInt32(&repairs))

	now = now.Add(wingetRepairRetryAfter)
	require.NoError(t, r.repair(context.Background()))
	assert.EqualValues(t, 2, atomic.LoadInt32(&repairs))
}

func TestWingetRepairerRunsOneRepairForConcurrentCallers(t *testing.T) {
	release := make(chan struct{})
	var repairs int32
	r := &wingetRepairer{now: time.Now, run: func(context.Context) error {
		atomic.AddInt32(&repairs, 1)
		<-release
		return nil
	}}

	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { errs <- r.repair(context.Background()) }()
	}
	require.Eventually(t, func() bool { return atomic.LoadInt32(&repairs) == 1 }, time.Second, time.Millisecond)
	close(release)
	for i := 0; i < 2; i++ {
		require.NoError(t, <-errs)
	}
	assert.EqualValues(t, 1, atomic.LoadInt32(&repairs))
}

func TestRepairWingetUpgradesWithPinningBypassed(t *testing.T) {
	rec := stubWingetExec(t, func(int, []string) ([]byte, error) { return nil, nil })
	var installs int32
	stubWingetBootstrap(t,
		func(context.Context) error { atomic.AddInt32(&installs, 1); return nil },
		func() (string, error) { return "", errors.New("winget.exe not found") },
	)

	require.NoError(t, repairWinget(context.Background()))
	assert.Equal(t, []string{
		"settings --enable BypassCertificatePinningForMicrosoftStore",
		"upgrade --id Microsoft.AppInstaller --exact --silent --accept-source-agreements --accept-package-agreements --disable-interactivity",
		"settings --disable BypassCertificatePinningForMicrosoftStore",
	}, rec.commands())
	assert.Zero(t, atomic.LoadInt32(&installs))
}

func TestRepairWingetReinstallsWhenTheUpgradeFails(t *testing.T) {
	rec := stubWingetExec(t, func(_ int, args []string) ([]byte, error) {
		if args[0] == "upgrade" {
			return []byte("No installed package found matching input criteria."), errors.New("exit status 1")
		}
		return nil, nil
	})
	var installs int32
	stubWingetBootstrap(t,
		func(context.Context) error { atomic.AddInt32(&installs, 1); return nil },
		func() (string, error) { return "", errors.New("winget.exe not found") },
	)

	require.NoError(t, repairWinget(context.Background()))
	assert.EqualValues(t, 1, atomic.LoadInt32(&installs))
	commands := rec.commands()
	require.Len(t, commands, 3)
	assert.Equal(t, "settings --disable BypassCertificatePinningForMicrosoftStore", commands[2])
}

func TestRepairWingetFailsWhenTheBypassStaysOn(t *testing.T) {
	stubWingetExec(t, func(_ int, args []string) ([]byte, error) {
		if args[0] == "settings" && args[1] == "--disable" {
			return nil, errors.New("exit status 1")
		}
		return nil, nil
	})
	stubWingetBootstrap(t,
		func(context.Context) error { return nil },
		func() (string, error) { return "", errors.New("winget.exe not found") },
	)

	assert.ErrorContains(t, repairWinget(context.Background()), "failed to disable BypassCertificatePinningForMicrosoftStore")
}

func TestGetWingetPathPicksTheNewestVersion(t *testing.T) {
	programFiles := t.TempDir()
	t.Setenv("ProgramW6432", programFiles)
	for _, version := range []string{"1.21.3482.0", "1.26.430.0", "1.9.25200.0"} {
		dir := filepath.Join(programFiles, "WindowsApps", "Microsoft.DesktopAppInstaller_"+version+"_x64__8wekyb3d8bbwe")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "winget.exe"), nil, 0o644))
	}

	got, err := GetWingetPath()
	require.NoError(t, err)
	assert.Equal(t, "1.26.430.0", wingetPackageVersion(got))
}
