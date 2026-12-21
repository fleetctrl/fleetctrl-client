package auth

import (
	"os"
	"path/filepath"
	"testing"

	consts "KiskaLE/RustDesk-ID/internal/const"
	"github.com/golang-jwt/jwt"
	"github.com/stretchr/testify/require"
)

func TestDeviceKeyReusedAcrossEnrollmentAttempts(t *testing.T) {
	original := consts.ProgramDataDir
	consts.ProgramDataDir = t.TempDir()
	t.Cleanup(func() { consts.ProgramDataDir = original })
	store := MachineStore{}
	jkt, err := store.PrepareKey()
	require.NoError(t, err)
	require.NotEmpty(t, jkt)
	path := filepath.Join(consts.ProgramDataDir, "certs", "priv.jwk")
	encrypted, err := os.ReadFile(path)
	require.NoError(t, err)
	key, err := loadPrivJWK(filepath.Dir(path), filepath.Base(path))
	require.NoError(t, err)
	var lastJTI string
	for _, url := range []string{"https://hub/api/enroll/requests", "https://hub/api/enroll/requests/id"} {
		same, err := store.PrepareKey()
		require.NoError(t, err)
		require.Equal(t, jkt, same)
		proof, err := CreateDPoPWithMethod("POST", url, "")
		require.NoError(t, err)
		token, err := jwt.Parse(proof, func(token *jwt.Token) (any, error) { return &key.PublicKey, nil })
		require.NoError(t, err)
		require.Equal(t, "ES256", token.Header["alg"])
		require.NotContains(t, token.Header["jwk"], "d")
		claims := token.Claims.(jwt.MapClaims)
		require.Equal(t, url, claims["htu"])
		require.Equal(t, "POST", claims["htm"])
		require.NotContains(t, claims, "ath")
		require.NotEqual(t, lastJTI, claims["jti"])
		lastJTI = claims["jti"].(string)
	}
	current, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, encrypted, current)
	require.NoError(t, os.WriteFile(path, []byte("corrupt"), 0600))
	_, err = store.PrepareKey()
	require.Error(t, err)
	current, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "corrupt", string(current))
}
