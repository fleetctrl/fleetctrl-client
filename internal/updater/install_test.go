package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	consts "KiskaLE/RustDesk-ID/internal/const"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type hub struct {
	*httptest.Server
	downloads atomic.Int32
}

func newHub(t *testing.T, content []byte) *hub {
	h := &hub{}
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.downloads.Add(1)
		assert.Equal(t, "/client/download/abc.msi", r.URL.Path)
		_, _ = w.Write(content)
	}))
	t.Cleanup(h.Close)
	return h
}

func advertise(hash string) *http.Response {
	response := &http.Response{Header: http.Header{}}
	response.Header.Set("X-Client-Update", `{"version":"99.0.0","id":"abc.msi","hash":"`+hash+`"}`)
	return response
}

func hashOf(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func waitUntilIdle(t *testing.T, u *Updater) {
	t.Helper()
	require.Eventually(t, func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return !u.updating
	}, 5*time.Second, 5*time.Millisecond)
}

func TestFailedUpdateIsNotRepeatedEvenAfterRestart(t *testing.T) {
	defer func(v string) { consts.Version = v }(consts.Version)
	consts.Version = "2.5.0"
	content := append(append([]byte{}, msiSignature...), "package"...)
	server := newHub(t, content)
	dir := filepath.Join(t.TempDir(), "updates")
	require.NoError(t, os.Mkdir(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, packageName), []byte("left over"), 0644))

	var installed atomic.Int32
	install := func(path, version string) error {
		installed.Add(1)
		assert.Equal(t, filepath.Join(dir, "fleetctrl-client.msi"), path)
		assert.Equal(t, "99.0.0", version)
		data, err := os.ReadFile(path)
		assert.NoError(t, err)
		assert.Equal(t, content, data)
		// Saved before the installer can stop the service.
		assert.Equal(t, 1, loadAttempt(dir).Count)
		return errors.New("blocked by antivirus")
	}
	for range 2 { // the second round is a restarted service
		u := newUpdater(server.URL, dir)
		u.install = install
		for range 3 {
			u.ProcessUpdate(advertise(hashOf(content)))
			waitUntilIdle(t, u)
		}
	}
	assert.EqualValues(t, 1, server.downloads.Load())
	assert.EqualValues(t, 1, installed.Load())
	assert.NoFileExists(t, filepath.Join(dir, packageName))
}

func TestOnlyVerifiedMSIPackagesAreInstalled(t *testing.T) {
	msi := append(append([]byte{}, msiSignature...), "package"...)
	exe := []byte("MZ\x90\x00 program")
	for name, tt := range map[string]struct {
		content []byte
		hash    string
	}{
		"EXE":        {exe, hashOf(exe)},
		"empty":      {nil, hashOf(nil)},
		"wrong hash": {msi, hashOf(exe)},
	} {
		t.Run(name, func(t *testing.T) {
			server := newHub(t, tt.content)
			u := newUpdater(server.URL, filepath.Join(t.TempDir(), "updates"))
			u.install = func(string, string) error {
				t.Error("installed")
				return nil
			}
			info := &UpdateInfo{Version: "99.0.0", ID: "abc.msi", Hash: tt.hash}
			require.Error(t, u.downloadAndInstall(info, attempt{}.next(info, time.Now())))
			assert.NoFileExists(t, filepath.Join(u.dir, packageName))
		})
	}
}

func TestPrepareDirReplacesLink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	require.NoError(t, os.Mkdir(target, 0755))
	kept := filepath.Join(target, "kept.txt")
	require.NoError(t, os.WriteFile(kept, nil, 0644))
	dir := filepath.Join(root, "updates")
	if err := os.Symlink(target, dir); err != nil {
		t.Skipf("cannot create links: %v", err)
	}
	require.NoError(t, prepareDir(dir))
	info, err := os.Lstat(dir)
	require.NoError(t, err)
	assert.True(t, info.IsDir())
	assert.FileExists(t, kept)
}
