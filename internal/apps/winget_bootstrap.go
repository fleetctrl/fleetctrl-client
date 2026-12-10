package apps

import (
	consts "KiskaLE/RustDesk-ID/internal/const"
	"KiskaLE/RustDesk-ID/internal/utils"
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Winget is installed from the release assets of github.com/microsoft/winget-cli and
// provisioned for all users with DISM, which also stages it in Program Files\WindowsApps,
// where GetWingetPath looks for it. This works from the LocalSystem service without a
// signed-in user, the Microsoft Store, or PowerShell.
const (
	wingetReleaseAPIURL       = "https://api.github.com/repos/microsoft/winget-cli/releases/latest"
	wingetLatestDownloadURL   = "https://github.com/microsoft/winget-cli/releases/latest/download/"
	wingetBundleAssetName     = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle"
	wingetDepsAssetName       = "DesktopAppInstaller_Dependencies.zip"
	wingetLicenseAssetSuffix  = "_License1.xml"
	wingetBootstrapTimeout    = 45 * time.Minute
	wingetBootstrapRetryAfter = 6 * time.Hour
	// The service looks for the x64 winget.exe only (see GetWingetPath), so the
	// dependencies are taken for x64 too.
	wingetDepsArch = "x64"
)

var sha256HexPattern = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)

// wingetHTTPClient downloads from GitHub. It must not be http.DefaultClient, which
// carries the hub's access token and DPoP proof (see auth.InitHTTPClient).
var wingetHTTPClient = &http.Client{Timeout: 30 * time.Minute}

// installWingetFunc and findWingetFunc are replaced in tests.
var (
	installWingetFunc = installWinget
	findWingetFunc    = GetWingetPath
)

type wingetBootstrapper struct {
	mu          sync.Mutex
	running     chan struct{} // closed when the running attempt ends; nil when none runs
	lastErr     error
	lastAttempt time.Time
	now         func() time.Time
}

var defaultWingetBootstrapper = &wingetBootstrapper{now: time.Now}

// EnsureWinget returns the path of winget.exe and installs winget when it is missing.
// The installation runs once at a time and outlives ctx: a caller whose ctx ends gets
// an error, but the installation goes on for the next caller. After a failed attempt
// the next one starts no sooner than wingetBootstrapRetryAfter.
func EnsureWinget(ctx context.Context) (string, error) {
	return defaultWingetBootstrapper.ensure(ctx)
}

func (b *wingetBootstrapper) ensure(ctx context.Context) (string, error) {
	if wingetPath, err := findWingetFunc(); err == nil {
		return wingetPath, nil
	}

	done, err := b.start()
	if err != nil {
		return "", err
	}

	select {
	case <-done:
	case <-ctx.Done():
		return "", fmt.Errorf("winget is not installed yet, its installation is still running: %w", ctx.Err())
	}

	b.mu.Lock()
	lastErr := b.lastErr
	b.mu.Unlock()
	if lastErr != nil {
		return "", fmt.Errorf("winget is not installed and installing it failed: %w", lastErr)
	}
	return findWingetFunc()
}

// start returns a channel closed when the installation ends, starting it unless one
// is running already. It returns an error while a failed attempt is too recent.
func (b *wingetBootstrapper) start() (<-chan struct{}, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.running != nil {
		return b.running, nil
	}
	if b.lastErr != nil {
		if next := b.lastAttempt.Add(wingetBootstrapRetryAfter); b.now().Before(next) {
			return nil, fmt.Errorf("winget is not installed; installing it failed at %s (%v), next attempt after %s",
				b.lastAttempt.Format(time.RFC3339), b.lastErr, next.Format(time.RFC3339))
		}
	}

	done := make(chan struct{})
	b.running = done
	b.lastAttempt = b.now()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), wingetBootstrapTimeout)
		defer cancel()

		utils.Info("winget.exe was not found, installing winget...")
		err := installWingetFunc(ctx)
		if err == nil {
			if _, findErr := findWingetFunc(); findErr != nil {
				err = fmt.Errorf("installation finished but winget.exe was not found: %v", findErr)
			}
		}
		if err != nil {
			utils.Errorf("Failed to install winget: %v", err)
		} else {
			utils.Info("winget installed")
		}

		b.mu.Lock()
		b.lastErr = err
		b.running = nil
		b.mu.Unlock()
		close(done)
	}()

	return done, nil
}

// wingetAsset is a file to download with the SHA-256 it must have; an empty hash
// means the file is not checked.
type wingetAsset struct {
	name   string
	url    string
	sha256 string
}

type wingetPackageSet struct {
	version string
	bundle  wingetAsset
	deps    wingetAsset
	license *wingetAsset // nil: provisioned with /SkipLicense
}

func installWinget(ctx context.Context) error {
	set, err := resolveWingetPackageSet(ctx)
	if err != nil {
		return err
	}
	utils.Infof("Installing winget %s from GitHub...", set.version)

	workDir, err := os.MkdirTemp("", "fleetctrl-winget-")
	if err != nil {
		return fmt.Errorf("failed to create a temporary directory: %v", err)
	}
	defer os.RemoveAll(workDir)

	bundlePath := filepath.Join(workDir, set.bundle.name)
	if err := downloadWingetAsset(ctx, set.bundle, bundlePath); err != nil {
		return err
	}

	depsZipPath := filepath.Join(workDir, set.deps.name)
	if err := downloadWingetAsset(ctx, set.deps, depsZipPath); err != nil {
		return err
	}
	depPaths, err := extractWingetDependencies(depsZipPath, filepath.Join(workDir, "deps"), wingetDepsArch)
	if err != nil {
		return err
	}

	licensePath := ""
	if set.license != nil {
		licensePath = filepath.Join(workDir, set.license.name)
		if err := downloadWingetAsset(ctx, *set.license, licensePath); err != nil {
			return err
		}
	}

	return provisionAppxPackage(ctx, bundlePath, depPaths, licensePath)
}

// resolveWingetPackageSet finds the assets of the latest winget release. It asks the
// GitHub API first, which also names the license file; when the API is unavailable,
// for example because many devices share an IP address and hit its rate limit, it
// falls back to the fixed download links and provisions without the license.
func resolveWingetPackageSet(ctx context.Context) (*wingetPackageSet, error) {
	set, apiErr := wingetPackageSetFromAPI(ctx)
	if apiErr == nil {
		return set, nil
	}
	utils.Errorf("GitHub API lookup of the latest winget release failed, using the fixed download links: %v", apiErr)

	set, err := wingetPackageSetFromLatestLinks(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to find the latest winget release: %v; GitHub API: %v", err, apiErr)
	}
	return set, nil
}

type githubRelease struct {
	TagName string               `json:"tag_name"`
	Assets  []githubReleaseAsset `json:"assets"`
}

type githubReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"` // "sha256:<hex>"
}

func wingetPackageSetFromAPI(ctx context.Context) (*wingetPackageSet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wingetReleaseAPIURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "fleetctrl-client/"+consts.Version)

	resp, err := wingetHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var release githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&release); err != nil {
		return nil, fmt.Errorf("failed to decode the release: %v", err)
	}
	return wingetPackageSetFromRelease(ctx, release)
}

func wingetPackageSetFromRelease(ctx context.Context, release githubRelease) (*wingetPackageSet, error) {
	urls := map[string]string{}
	digests := map[string]string{}
	set := &wingetPackageSet{version: release.TagName}

	for _, a := range release.Assets {
		urls[a.Name] = a.BrowserDownloadURL
		digests[a.Name] = strings.TrimPrefix(strings.ToLower(a.Digest), "sha256:")
		if strings.HasSuffix(a.Name, wingetLicenseAssetSuffix) && set.license == nil {
			set.license = &wingetAsset{name: a.Name, url: a.BrowserDownloadURL, sha256: digests[a.Name]}
		}
	}

	// The package and its dependencies must be checked: take the hash from the
	// asset digest, or else from the .txt file the release publishes next to them.
	required := func(name, txtName string) (wingetAsset, error) {
		url, ok := urls[name]
		if !ok {
			return wingetAsset{}, fmt.Errorf("release %s has no asset %s", release.TagName, name)
		}
		hash := digests[name]
		if !sha256HexPattern.MatchString(hash) {
			txtURL, ok := urls[txtName]
			if !ok {
				return wingetAsset{}, fmt.Errorf("release %s has no SHA-256 for %s", release.TagName, name)
			}
			var err error
			if hash, err = fetchSHA256File(ctx, txtURL); err != nil {
				return wingetAsset{}, err
			}
		}
		return wingetAsset{name: name, url: url, sha256: hash}, nil
	}

	var err error
	if set.bundle, err = required(wingetBundleAssetName, strings.TrimSuffix(wingetBundleAssetName, ".msixbundle")+".txt"); err != nil {
		return nil, err
	}
	if set.deps, err = required(wingetDepsAssetName, strings.TrimSuffix(wingetDepsAssetName, ".zip")+".txt"); err != nil {
		return nil, err
	}
	return set, nil
}

func wingetPackageSetFromLatestLinks(ctx context.Context) (*wingetPackageSet, error) {
	asset := func(name, txtName string) (wingetAsset, error) {
		hash, err := fetchSHA256File(ctx, wingetLatestDownloadURL+txtName)
		if err != nil {
			return wingetAsset{}, err
		}
		return wingetAsset{name: name, url: wingetLatestDownloadURL + name, sha256: hash}, nil
	}

	set := &wingetPackageSet{version: "latest"}
	var err error
	if set.bundle, err = asset(wingetBundleAssetName, strings.TrimSuffix(wingetBundleAssetName, ".msixbundle")+".txt"); err != nil {
		return nil, err
	}
	if set.deps, err = asset(wingetDepsAssetName, strings.TrimSuffix(wingetDepsAssetName, ".zip")+".txt"); err != nil {
		return nil, err
	}
	return set, nil
}

// fetchSHA256File reads a file holding a hex SHA-256, as winget releases publish them.
func fetchSHA256File(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := wingetHTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to download %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("failed to download %s: HTTP %d", url, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return "", fmt.Errorf("failed to read %s: %v", url, err)
	}
	hash := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	if !sha256HexPattern.MatchString(hash) {
		return "", fmt.Errorf("%s does not hold a SHA-256", url)
	}
	return strings.ToLower(hash), nil
}

func downloadWingetAsset(ctx context.Context, asset wingetAsset, dest string) error {
	utils.Infof("Downloading %s...", asset.url)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.url, nil)
	if err != nil {
		return err
	}
	resp, err := wingetHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to download %s: %v", asset.name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to download %s: HTTP %d", asset.name, resp.StatusCode)
	}

	f, err := os.Create(dest)
	if err != nil {
		return fmt.Errorf("failed to create %s: %v", dest, err)
	}
	hasher := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(f, hasher), resp.Body)
	closeErr := f.Close()
	if copyErr != nil {
		return fmt.Errorf("failed to download %s: %v", asset.name, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("failed to save %s: %v", asset.name, closeErr)
	}

	if asset.sha256 != "" {
		if got := hex.EncodeToString(hasher.Sum(nil)); !strings.EqualFold(got, asset.sha256) {
			return fmt.Errorf("SHA-256 mismatch for %s: expected %s, got %s", asset.name, asset.sha256, got)
		}
	}
	return nil
}

// extractWingetDependencies extracts the packages of one architecture, such as
// x64/Microsoft.VCLibs.140.00.UWPDesktop_14.0.33728.0_x64.appx, from
// DesktopAppInstaller_Dependencies.zip and returns their paths.
func extractWingetDependencies(zipPath, destDir, arch string) ([]string, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %v", filepath.Base(zipPath), err)
	}
	defer r.Close()

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, err
	}

	var paths []string
	for _, f := range r.File {
		dir, name := path.Split(strings.ReplaceAll(f.Name, `\`, "/"))
		if !strings.EqualFold(strings.Trim(dir, "/"), arch) || name == "" {
			continue
		}
		ext := strings.ToLower(path.Ext(name))
		if ext != ".appx" && ext != ".msix" {
			continue
		}
		// name has no separators, so the file stays in destDir.
		dest := filepath.Join(destDir, name)
		if err := extractZipFile(f, dest); err != nil {
			return nil, err
		}
		paths = append(paths, dest)
	}

	if len(paths) == 0 {
		return nil, fmt.Errorf("%s has no %s packages", filepath.Base(zipPath), arch)
	}
	return paths, nil
}

func extractZipFile(f *zip.File, dest string) error {
	src, err := f.Open()
	if err != nil {
		return fmt.Errorf("failed to read %s: %v", f.Name, err)
	}
	defer src.Close()

	out, err := os.Create(dest)
	if err != nil {
		return fmt.Errorf("failed to create %s: %v", dest, err)
	}
	if _, err := io.Copy(out, src); err != nil {
		out.Close()
		return fmt.Errorf("failed to extract %s: %v", f.Name, err)
	}
	return out.Close()
}

// provisionAppxPackage provisions the package for all users with DISM, which stages
// it in Program Files\WindowsApps at once and registers it for each user at sign-in.
func provisionAppxPackage(ctx context.Context, packagePath string, dependencyPaths []string, licensePath string) error {
	args := dismProvisionArgs(packagePath, dependencyPaths, licensePath)

	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	cmd := exec.CommandContext(ctx, filepath.Join(systemRoot, "System32", "dism.exe"), args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("DISM failed to provision winget: %v (output: %s)", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func dismProvisionArgs(packagePath string, dependencyPaths []string, licensePath string) []string {
	args := []string{
		"/Online",
		"/Add-ProvisionedAppxPackage",
		"/PackagePath:" + packagePath,
	}
	for _, dep := range dependencyPaths {
		args = append(args, "/DependencyPackagePath:"+dep)
	}
	if licensePath != "" {
		args = append(args, "/LicensePath:"+licensePath)
	} else {
		args = append(args, "/SkipLicense")
	}
	return append(args, "/NoRestart", "/English")
}
