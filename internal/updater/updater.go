package updater

import (
	consts "KiskaLE/RustDesk-ID/internal/const"
	"KiskaLE/RustDesk-ID/internal/utils"
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UpdateInfo contains information about an available update parsed from X-Client-Update header
type UpdateInfo struct {
	Version string `json:"version"`
	ID      string `json:"id"`
	Hash    string `json:"hash"`
}

// Updater handles automatic client updates
type Updater struct {
	serverURL string
	dir       string
	install   func(msiPath, newVersion string) error

	mu          sync.Mutex
	updating    bool
	last        attempt
	pending     attempt
	reporting   bool
	retryReport time.Time
}

var (
	globalUpdater     *Updater
	globalUpdaterOnce sync.Once
)

// GetUpdater returns the singleton Updater instance
func GetUpdater() *Updater {
	return globalUpdater
}

// InitUpdater initializes the global updater with the server URL. A later call
// only switches the URL, since a new enrollment can use another hub.
func InitUpdater(serverURL string) {
	globalUpdaterOnce.Do(func() {
		globalUpdater = newUpdater(serverURL, filepath.Join(consts.ProgramDataDir, "updates"))
		globalUpdater.reporting = true
		globalUpdater.pending = globalUpdater.last
	})
	globalUpdater.mu.Lock()
	defer globalUpdater.mu.Unlock()
	globalUpdater.serverURL = serverURL
}

func (u *Updater) hubURL() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.serverURL
}

func newUpdater(serverURL, dir string) *Updater {
	return &Updater{serverURL: serverURL, dir: dir, install: installGuarded, last: loadAttempt(dir)}
}

// CheckUpdateHeader parses the X-Client-Update header from an HTTP response
// Returns nil if no update is available
func CheckUpdateHeader(resp *http.Response) *UpdateInfo {
	updateHeader := resp.Header.Get("X-Client-Update")
	if updateHeader == "" {
		return nil
	}

	var info UpdateInfo
	if err := json.Unmarshal([]byte(updateHeader), &info); err != nil {
		utils.Errorf("Failed to parse X-Client-Update header: %v", err)
		return nil
	}

	// Only trigger an update when the advertised version is actually newer.
	// Plain inequality would attempt downgrades, which MajorUpgrade rejects.
	if compareVersions(info.Version, consts.Version) <= 0 {
		return nil
	}

	return &info
}

// ProcessUpdate handles the update if an update header is present in the response
// This is called from the HTTP middleware after every request
func (u *Updater) ProcessUpdate(resp *http.Response) {
	if resp.Request != nil && strings.HasSuffix(resp.Request.URL.Path, "/client/status") {
		return
	}
	u.confirmStartup()
	info := CheckUpdateHeader(resp)
	if info == nil {
		return
	}

	// The hub advertises the update in every response. Avoid concurrent attempts
	// and wait after a failed one.
	u.mu.Lock()
	if u.updating || !u.last.allows(info, time.Now()) {
		u.mu.Unlock()
		return
	}
	u.updating = true
	u.last = u.last.next(info, time.Now())
	current := u.last
	u.pending = attempt{}
	u.mu.Unlock()

	// Run update in background
	go func() {
		defer func() {
			u.mu.Lock()
			u.updating = false
			u.mu.Unlock()
		}()

		utils.Infof("New version available: %s (current: %s)", info.Version, consts.Version)

		u.report(current, "downloading", "")
		if err := u.downloadAndInstall(info, current); err != nil {
			if !u.report(current, "failed", err.Error()) && u.reporting {
				u.mu.Lock()
				u.pending = current
				u.retryReport = time.Now().Add(time.Minute)
				u.mu.Unlock()
			}
			utils.Errorf("Update to %s failed, next attempt after %s: %v",
				info.Version, current.NotBefore.Local().Format(time.DateTime), err)
		}
	}()
}

// downloadAndInstall downloads the new package, verifies its hash and installs it.
func (u *Updater) downloadAndInstall(info *UpdateInfo, current attempt) error {
	if err := prepareDir(u.dir); err != nil {
		return fmt.Errorf("prepare %s: %w", u.dir, err)
	}
	// The installer restarts this service, so save the attempt before it starts.
	if err := current.save(u.dir); err != nil {
		return fmt.Errorf("save update attempt: %w", err)
	}

	msiPath, err := u.download(info)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	// A successful update normally stops this process first and leaves the
	// package behind; prepareDir removes it before the next update.
	defer os.Remove(msiPath)

	if err := u.verifyHash(msiPath, info.Hash); err != nil {
		return fmt.Errorf("hash verification failed: %w", err)
	}
	utils.Info("Update downloaded and verified successfully")
	u.report(current, "installing", "")
	return u.install(msiPath, info.Version)
}

// download saves the package offered by the hub under a fixed name, so that
// antivirus rules can refer to it.
func (u *Updater) download(info *UpdateInfo) (string, error) {
	resp, err := utils.Get(u.hubURL()+"/client/download/"+info.ID, map[string]string{
		"Content-Type": "application/json",
	})
	if err != nil {
		return "", fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	// The served Content-Type comes from the browser that uploaded the file and
	// cannot be trusted to identify MSI packages.
	body := bufio.NewReader(resp.Body)
	if signature, _ := body.Peek(len(msiSignature)); !bytes.Equal(signature, msiSignature) {
		return "", errNotMSI
	}

	msiPath := filepath.Join(u.dir, packageName)
	file, err := os.OpenFile(msiPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(file, body)
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		os.Remove(msiPath)
		return "", fmt.Errorf("save package: %w", err)
	}
	return msiPath, nil
}

const packageName = "fleetctrl-client.msi"

var errNotMSI = errors.New("the update offered by the hub is not an MSI package")

// msiSignature is the OLE compound file header that every MSI package starts with.
var msiSignature = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

// verifyHash verifies the SHA256 hash of the downloaded file
func (u *Updater) verifyHash(filePath, expectedHash string) error {
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return fmt.Errorf("failed to calculate hash: %w", err)
	}

	calculatedHash := hex.EncodeToString(hasher.Sum(nil))

	// Case insensitive comparison for hex strings
	if !strings.EqualFold(calculatedHash, expectedHash) {
		return fmt.Errorf("hash mismatch: expected %s, got %s", expectedHash, calculatedHash)
	}

	utils.Infof("Hash verified: %s", calculatedHash)
	return nil
}

// compareVersions compares versions such as 2.5.0 and 2.5.0-rc.1.
// Returns -1 if a < b, 0 if equal, 1 if a > b. The dotted numbers decide
// first; when they are equal, a prerelease (2.5.0-rc) is older than its
// release (2.5.0), so clients installed from a prerelease update to it.
func compareVersions(a, b string) int {
	aNum, aPre, _ := strings.Cut(strings.TrimSpace(a), "-")
	bNum, bPre, _ := strings.Cut(strings.TrimSpace(b), "-")
	if c := compareNumericVersions(aNum, bNum); c != 0 {
		return c
	}
	return comparePrereleases(aPre, bPre)
}

// compareNumericVersions compares dotted numbers; a missing part counts as 0.
func compareNumericVersions(a, b string) int {
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var av, bv int
		if i < len(as) {
			av, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			bv, _ = strconv.Atoi(bs[i])
		}
		if c := cmp.Compare(av, bv); c != 0 {
			return c
		}
	}
	return 0
}

// comparePrereleases orders prerelease suffixes as Semantic Versioning does:
// no suffix is newer than any suffix, dot-separated identifiers are compared
// in turn (numbers numerically and below text, text in ASCII order), and when
// one list of identifiers is a prefix of the other, the shorter one is older.
func comparePrereleases(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		an, aErr := strconv.Atoi(as[i])
		bn, bErr := strconv.Atoi(bs[i])
		var c int
		switch {
		case aErr == nil && bErr == nil:
			c = cmp.Compare(an, bn)
		case aErr == nil:
			c = -1
		case bErr == nil:
			c = 1
		default:
			c = strings.Compare(as[i], bs[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(as), len(bs))
}

// IsUpdatePath returns true if the path is an update-related endpoint
// These paths should bypass update checking to avoid recursion
func IsUpdatePath(path string) bool {
	return strings.HasPrefix(path, "/client/download/")
}
