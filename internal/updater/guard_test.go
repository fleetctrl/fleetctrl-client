package updater

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeService runs as long as start finds the expected program.
type fakeService struct {
	target  string
	works   string // content of client.exe that can run
	running bool
	missing bool
	starts  int
}

func (s *fakeService) stopped() (bool, error) {
	if s.missing {
		return false, errNoService
	}
	return !s.running, nil
}

func (s *fakeService) start() error {
	s.starts++
	data, err := os.ReadFile(s.target)
	if err != nil {
		return err
	}
	if string(data) != s.works {
		return errors.New("blocked")
	}
	s.running = true
	return nil
}

func TestWatcher(t *testing.T) {
	for _, tt := range []struct {
		name     string
		target   string // empty means that the file is missing
		service  fakeService
		want     string
		wantErr  bool
		attempts int
	}{
		{name: "working update", target: "new", service: fakeService{works: "new", running: true}, want: "new"},
		{name: "stopped service is started", target: "new", service: fakeService{works: "new"}, want: "new", attempts: 1},
		{name: "blocked program is replaced", target: "new", service: fakeService{works: "old"}, want: "old", wantErr: true, attempts: 3},
		{name: "removed program is replaced", service: fakeService{works: "old"}, want: "old", wantErr: true, attempts: 1},
		{name: "program removed under a running service", service: fakeService{works: "old", running: true}, want: "old", wantErr: true, attempts: 1},
		{name: "uninstalled client stays uninstalled", service: fakeService{works: "old", missing: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			previous, target := filepath.Join(dir, "previous.exe"), filepath.Join(dir, "client.exe")
			require.NoError(t, os.WriteFile(previous, []byte("old"), 0755))
			if tt.target != "" {
				require.NoError(t, os.WriteFile(target, []byte(tt.target), 0755))
			}
			tt.service.target = target
			err := watcher{service: &tt.service, previous: previous, target: target, checks: 10, tolerance: 3}.run()
			assert.Equal(t, tt.wantErr, err != nil, "%v", err)
			assert.Equal(t, tt.attempts, tt.service.starts)
			data, _ := os.ReadFile(target)
			assert.Equal(t, tt.want, string(data))
			if !tt.service.missing {
				assert.True(t, tt.service.running)
			}
		})
	}
}

func TestInstallArgs(t *testing.T) {
	assert.Equal(t, `/i "C:\a b\x.msi" /qn /norestart /l*v+ "C:\l.log" INSTALLDIR="C:\Program Files\fleetctrl"`,
		installArgs(`C:\a b\x.msi`, `C:\Program Files\fleetctrl`, `C:\l.log`))
}

func TestCheckPackageRejectsUnreadablePackage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, packageName)
	require.NoError(t, os.WriteFile(path, msiSignature, 0600))
	require.Error(t, checkPackage(path, filepath.Join(dir, stagedName), "1.0.0", 0))
}
