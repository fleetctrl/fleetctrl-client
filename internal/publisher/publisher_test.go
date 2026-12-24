package publisher

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sassoftware/relic/v8/lib/authenticode"
	"github.com/sassoftware/relic/v8/lib/certloader"
	"github.com/sassoftware/relic/v8/lib/comdoc"
	"github.com/stretchr/testify/require"
)

func testPublisher(t *testing.T) *certloader.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test publisher"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &certloader.Certificate{PrivateKey: key, Leaf: leaf, Certificates: []*x509.Certificate{leaf}}
}

func TestPublisherPolicy(t *testing.T) {
	c := testPublisher(t).Leaf
	require.True(t, selfSigned(c))
	require.NoError(t, checkLeaf(c, time.Now()))
	require.Error(t, checkLeaf(c, c.NotAfter.Add(time.Minute)))
	require.Error(t, checkLeaf(c, c.NotBefore.Add(-time.Minute)))
	c.IsCA = true
	require.Error(t, checkLeaf(c, time.Now()))
	c.IsCA = false
	c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	require.Error(t, checkLeaf(c, time.Now()))
	c.Signature[0] ^= 1
	require.False(t, selfSigned(c))
}

// Use an unsigned PE and WiX package supplied by CI. No signing secrets or
// Windows trust stores are needed to exercise real Authenticode signatures.
func TestSignedUpdates(t *testing.T) {
	exe, msi := os.Getenv("TEST_UNSIGNED_EXE"), os.Getenv("TEST_UNSIGNED_MSI")
	if exe == "" || msi == "" {
		t.Skip("requires unsigned Windows artifacts")
	}
	signer := testPublisher(t)
	old := CertificateDER
	t.Cleanup(func() { CertificateDER = old })
	CertificateDER = base64.StdEncoding.EncodeToString(signer.Leaf.Raw)
	dir := t.TempDir()
	client := filepath.Join(dir, "client.exe")
	f, err := os.Open(exe)
	require.NoError(t, err)
	defer f.Close()
	pe, err := authenticode.DigestPE(f, crypto.SHA256, false)
	require.NoError(t, err)
	patch, _, err := pe.Sign(t.Context(), signer, nil)
	require.NoError(t, err)
	require.NoError(t, patch.Apply(f, client))
	_, err = Verify(exe, msi)
	require.Error(t, err)
	_, err = Verify(client, msi)
	require.Error(t, err)
	raw, err := os.ReadFile(msi)
	require.NoError(t, err)
	signed := func(cert *certloader.Certificate) string {
		path := filepath.Join(t.TempDir(), "update.msi")
		require.NoError(t, os.WriteFile(path, raw, 0600))
		doc, err := comdoc.WritePath(path)
		require.NoError(t, err)
		digest, extended, err := authenticode.DigestMSI(doc, crypto.SHA256, true)
		require.NoError(t, err)
		sig, err := authenticode.SignMSIImprint(t.Context(), digest, crypto.SHA256, cert, nil)
		require.NoError(t, err)
		require.NoError(t, authenticode.InsertMSISignature(doc, sig.Raw, extended))
		require.NoError(t, doc.Close())
		return path
	}
	path := signed(signer)
	self, err := Verify(client, path)
	require.NoError(t, err)
	require.True(t, self)
	_, err = Verify(client, signed(testPublisher(t)))
	require.ErrorContains(t, err, "pinned publisher")
	CertificateDER = ""
	_, err = Verify(client, path)
	require.Error(t, err)
	CertificateDER = base64.StdEncoding.EncodeToString(signer.Leaf.Raw)
	doc, err := comdoc.WritePath(path)
	require.NoError(t, err)
	require.NoError(t, doc.AddFile("changed", []byte("modified after signing")))
	require.NoError(t, doc.Close())
	_, err = Verify(client, path)
	require.Error(t, err)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data[:len(data)/2], 0600))
	_, err = Verify(client, path)
	require.Error(t, err)
}
