// Package publisher verifies FleetCtrl releases against the build-time signing certificate.
package publisher

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/sassoftware/relic/v8/lib/authenticode"
)

// CertificateDER is set by the release linker. Only the public certificate is embedded.
var CertificateDER string

func anchor() (*x509.Certificate, error) {
	raw, err := base64.StdEncoding.DecodeString(CertificateDER)
	if err != nil || len(raw) == 0 {
		return nil, errors.New("missing FleetCtrl signing certificate")
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil, err
	}
	if err = checkLeaf(cert, time.Now()); err != nil {
		return nil, err
	}
	return cert, nil
}

func checkLeaf(c *x509.Certificate, now time.Time) error {
	if c.IsCA || len(c.UnhandledCriticalExtensions) != 0 || now.Before(c.NotBefore) || now.After(c.NotAfter) ||
		c.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageCodeSigning || len(c.UnknownExtKeyUsage) != 0 {
		return errors.New("expected a currently valid code-signing-only leaf certificate")
	}
	return nil
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func verifyClient(path string) (*x509.Certificate, error) {
	cert, err := anchor()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	signatures, err := authenticode.VerifyPE(f, false)
	if err != nil {
		return nil, fmt.Errorf("client signature: %w", err)
	}
	if len(signatures) != 1 || signatures[0].ImageHashFunc != crypto.SHA256 || !cert.Equal(signatures[0].Certificate) {
		return nil, errors.New("client signature does not match the pinned publisher")
	}
	return cert, nil
}

// Verify checks the signed file digests as well as the exact leaf certificate.
// Its result indicates whether the publisher is self-signed.
func Verify(client, msi string) (bool, error) {
	cert, err := verifyClient(client)
	if err != nil {
		return false, err
	}
	f, err := os.Open(msi)
	if err != nil {
		return false, err
	}
	defer f.Close()
	sig, err := authenticode.VerifyMSI(f, false)
	if err != nil {
		return false, fmt.Errorf("MSI signature: %w", err)
	}
	if sig.HashFunc != crypto.SHA256 || !cert.Equal(sig.Certificate) {
		return false, errors.New("MSI signature does not match the pinned publisher")
	}
	return selfSigned(cert), nil
}
