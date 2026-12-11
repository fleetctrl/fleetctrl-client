package apps

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func stubWingetBootstrap(t *testing.T, install func(context.Context) error, find func() (string, error)) {
	t.Helper()
	origInstall, origFind := installWingetFunc, findWingetFunc
	installWingetFunc, findWingetFunc = install, find
	t.Cleanup(func() { installWingetFunc, findWingetFunc = origInstall, origFind })
}

func TestEnsureWingetSkipsInstallWhenPresent(t *testing.T) {
	var installs int32
	stubWingetBootstrap(t,
		func(context.Context) error { atomic.AddInt32(&installs, 1); return nil },
		func() (string, error) { return `C:\winget.exe`, nil },
	)

	b := &wingetBootstrapper{now: time.Now}
	got, err := b.ensure(context.Background())
	require.NoError(t, err)
	assert.Equal(t, `C:\winget.exe`, got)
	assert.Zero(t, atomic.LoadInt32(&installs))
}

func TestEnsureWingetInstallsWhenMissing(t *testing.T) {
	var installed atomic.Bool
	var installs int32
	stubWingetBootstrap(t,
		func(context.Context) error {
			atomic.AddInt32(&installs, 1)
			installed.Store(true)
			return nil
		},
		func() (string, error) {
			if installed.Load() {
				return `C:\winget.exe`, nil
			}
			return "", errors.New("winget.exe not found")
		},
	)

	b := &wingetBootstrapper{now: time.Now}
	got, err := b.ensure(context.Background())
	require.NoError(t, err)
	assert.Equal(t, `C:\winget.exe`, got)
	assert.EqualValues(t, 1, atomic.LoadInt32(&installs))
}

func TestEnsureWingetWaitsBeforeRetryingAFailedInstall(t *testing.T) {
	var installs int32
	stubWingetBootstrap(t,
		func(context.Context) error { atomic.AddInt32(&installs, 1); return errors.New("dism failed") },
		func() (string, error) { return "", errors.New("winget.exe not found") },
	)

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	b := &wingetBootstrapper{now: func() time.Time { return now }}

	_, err := b.ensure(context.Background())
	require.ErrorContains(t, err, "dism failed")

	_, err = b.ensure(context.Background())
	require.ErrorContains(t, err, "next attempt after")
	assert.EqualValues(t, 1, atomic.LoadInt32(&installs))

	now = now.Add(wingetBootstrapRetryAfter)
	_, err = b.ensure(context.Background())
	require.ErrorContains(t, err, "dism failed")
	assert.EqualValues(t, 2, atomic.LoadInt32(&installs))
}

func TestEnsureWingetRunsOneInstallForConcurrentCallers(t *testing.T) {
	release := make(chan struct{})
	var installed atomic.Bool
	var installs int32
	stubWingetBootstrap(t,
		func(context.Context) error {
			atomic.AddInt32(&installs, 1)
			<-release
			installed.Store(true)
			return nil
		},
		func() (string, error) {
			if installed.Load() {
				return `C:\winget.exe`, nil
			}
			return "", errors.New("winget.exe not found")
		},
	)

	b := &wingetBootstrapper{now: time.Now}

	// A caller whose context ends stops waiting, but the installation goes on.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := b.ensure(ctx)
	require.ErrorIs(t, err, context.Canceled)

	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, err := b.ensure(context.Background())
			errs <- err
		}()
	}
	close(release)
	for i := 0; i < 2; i++ {
		require.NoError(t, <-errs)
	}
	assert.EqualValues(t, 1, atomic.LoadInt32(&installs))
}

func TestDismProvisionArgs(t *testing.T) {
	args := dismProvisionArgs(`C:\t\winget.msixbundle`, []string{`C:\t\a.appx`, `C:\t\b.appx`}, `C:\t\lic.xml`)
	assert.Equal(t, []string{
		"/Online", "/Add-ProvisionedAppxPackage",
		`/PackagePath:C:\t\winget.msixbundle`,
		`/DependencyPackagePath:C:\t\a.appx`,
		`/DependencyPackagePath:C:\t\b.appx`,
		`/LicensePath:C:\t\lic.xml`,
		"/NoRestart", "/English",
	}, args)

	args = dismProvisionArgs(`C:\t\winget.msixbundle`, nil, "")
	assert.Contains(t, args, "/SkipLicense")
}

func TestExtractWingetDependencies(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "deps.zip")
	f, err := os.Create(zipPath)
	require.NoError(t, err)
	w := zip.NewWriter(f)
	for _, name := range []string{
		"arm64/Microsoft.VCLibs.140.00_14.0.33519.0_arm64.appx",
		"x64/Microsoft.VCLibs.140.00_14.0.33519.0_x64.appx",
		"x64/Microsoft.WindowsAppRuntime.1.8_8000.616.304.0_x64.appx",
		"x64/readme.txt",
		"x86/Microsoft.VCLibs.140.00_14.0.33519.0_x86.appx",
	} {
		fw, err := w.Create(name)
		require.NoError(t, err)
		_, err = fw.Write([]byte(name))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	require.NoError(t, f.Close())

	paths, err := extractWingetDependencies(zipPath, filepath.Join(dir, "out"), "x64")
	require.NoError(t, err)
	require.Len(t, paths, 2)
	for _, p := range paths {
		assert.True(t, strings.HasSuffix(p, "_x64.appx"), p)
		content, err := os.ReadFile(p)
		require.NoError(t, err)
		assert.Equal(t, "x64/"+filepath.Base(p), string(content))
	}

	_, err = extractWingetDependencies(zipPath, filepath.Join(dir, "out2"), "ppc")
	assert.Error(t, err)
}

func TestWingetPackageSetFromRelease(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	release := githubRelease{TagName: "v1.29.380", Assets: []githubReleaseAsset{
		{Name: wingetBundleAssetName, BrowserDownloadURL: "https://example.test/bundle", Digest: "sha256:" + hash},
		{Name: wingetDepsAssetName, BrowserDownloadURL: "https://example.test/deps", Digest: "sha256:" + strings.ToUpper(hash)},
		{Name: "e53e159d00e04f729cc2180cffd1c02e_License1.xml", BrowserDownloadURL: "https://example.test/license"},
	}}

	set, err := wingetPackageSetFromRelease(context.Background(), release)
	require.NoError(t, err)
	assert.Equal(t, "v1.29.380", set.version)
	assert.Equal(t, wingetAsset{name: wingetBundleAssetName, url: "https://example.test/bundle", sha256: hash}, set.bundle)
	assert.Equal(t, hash, set.deps.sha256)
	require.NotNil(t, set.license)
	assert.Equal(t, "https://example.test/license", set.license.url)

	// Without a digest and without the .txt asset the package cannot be checked.
	release.Assets[0].Digest = ""
	_, err = wingetPackageSetFromRelease(context.Background(), release)
	assert.ErrorContains(t, err, "no SHA-256")
}

func TestDownloadWingetAssetChecksSHA256(t *testing.T) {
	body := []byte("package bytes")
	sum := sha256.Sum256(body)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "pkg")
	err := downloadWingetAsset(context.Background(), wingetAsset{name: "pkg", url: srv.URL, sha256: hex.EncodeToString(sum[:])}, dest)
	require.NoError(t, err)
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, body, got)

	err = downloadWingetAsset(context.Background(), wingetAsset{name: "pkg", url: srv.URL, sha256: strings.Repeat("0", 64)}, dest)
	assert.ErrorContains(t, err, "SHA-256 mismatch")
}

func TestFetchSHA256File(t *testing.T) {
	hash := strings.Repeat("AB", 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			_, _ = w.Write([]byte("not a hash"))
			return
		}
		_, _ = w.Write([]byte("\ufeff" + hash + "\r\n"))
	}))
	defer srv.Close()

	got, err := fetchSHA256File(context.Background(), srv.URL+"/ok")
	require.NoError(t, err)
	assert.Equal(t, strings.ToLower(hash), got)

	_, err = fetchSHA256File(context.Background(), srv.URL+"/bad")
	assert.Error(t, err)
}
