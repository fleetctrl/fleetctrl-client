package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"

	"KiskaLE/RustDesk-ID/internal/auth/enrollment"
	consts "KiskaLE/RustDesk-ID/internal/const"
	"KiskaLE/RustDesk-ID/internal/registry"
	"KiskaLE/RustDesk-ID/internal/utils"
	"github.com/billgraziano/dpapi"
	"golang.org/x/sys/windows"
	winreg "golang.org/x/sys/windows/registry"
)

type MachineStore struct{}

func SavedEndpoint() (string, error) {
	raw, _, err := registry.GetOptionalRegisteryValue(winreg.LOCAL_MACHINE, consts.RegisteryRootKey, "server_url")
	if err != nil || raw == "" {
		return "", err
	}
	return enrollment.Endpoint(raw)
}

func (MachineStore) SaveEndpoint(endpoint string) error {
	return registry.SetRegisteryValue(winreg.LOCAL_MACHINE, consts.RegisteryRootKey, "server_url", registry.RegistryValue{Type: registry.RegistryString, Value: endpoint})
}

// Machine-scoped DPAPI permits decryption by other local accounts, so restrict
// the files themselves to SYSTEM and elevated administrators as well.
func secureDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func (MachineStore) PrepareKey() (string, error) {
	dir := filepath.Join(consts.ProgramDataDir, "certs")
	priv, err := loadPrivJWK(dir, "priv.jwk")
	if errors.Is(err, os.ErrNotExist) {
		// An unreadable or damaged existing key must never be replaced.
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", err
		}
		if err := savePrivJWK(priv, dir, "priv.jwk"); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	return JKTFromJWK(&priv.PublicKey)
}

func (MachineStore) SavePendingKey(key string) error { return SavePendingEnrollToken(key) }
func requestPath() string {
	return filepath.Join(consts.ProgramDataDir, "tokens", "enroll_request.dat")
}

func (MachineStore) SaveRequest(request *enrollment.Challenge) error {
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	enc, err := dpapi.EncryptMachineLocal(string(data))
	if err != nil {
		return err
	}
	return os.WriteFile(requestPath(), []byte(enc), 0600)
}

func (MachineStore) ClearPending() error {
	if err := ClearPendingEnrollToken(); err != nil {
		return err
	}
	if err := os.Remove(requestPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (MachineStore) SaveIdentity(r enrollment.Result) error {
	if err := SaveDeviceID(r.DeviceID); err != nil {
		return err
	}
	return SaveRefershToken(r.Tokens.RefreshToken, consts.ProgramDataDir+"/tokens", "refresh_token.txt")
}

func NewEnrollment(ctx context.Context) (*enrollment.Controller, error) {
	var cfg enrollment.Config
	var err error
	for _, dir := range []string{"certs", "tokens"} {
		if err := secureDir(filepath.Join(consts.ProgramDataDir, dir)); err != nil {
			return nil, err
		}
	}
	if cfg.Name, err = utils.GetComputerName(); err != nil {
		return nil, err
	}
	if cfg.ServerURL, err = SavedEndpoint(); err != nil {
		return nil, err
	}
	if cfg.DeviceID, _, err = LoadDeviceID(); err != nil {
		return nil, err
	}
	if cfg.DeviceID == "" {
		// Keep the IPC setup path available even if a pending file was damaged.
		if cfg.PendingKey, _, err = LoadPendingEnrollToken(); err != nil {
			utils.Error("Cannot read pending enrollment key. Start enrollment again.")
		} else if cfg.PendingKey == "" {
			if cfg.PendingRequest, err = loadPendingRequest(); err != nil {
				utils.Error("Cannot read pending enrollment request. Start enrollment again.")
			}
		}
	}
	return enrollment.New(ctx, cfg, MachineStore{}, func(target string) (string, error) {
		return CreateDPoPWithMethod(http.MethodPost, target, "")
	})
}

func loadPendingRequest() (*enrollment.Challenge, error) {
	raw, err := os.ReadFile(requestPath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	plain, err := dpapi.Decrypt(string(raw))
	if err != nil {
		return nil, err
	}
	var request enrollment.Challenge
	if err := json.Unmarshal([]byte(plain), &request); err != nil {
		return nil, err
	}
	return &request, nil
}
