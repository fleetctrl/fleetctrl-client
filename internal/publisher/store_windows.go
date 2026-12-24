package publisher

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TrustMachine is an explicit fresh-install action. Never accept a path or a
// certificate supplied by the Hub, the MSI command line or the network.
func TrustMachine(fingerprint string) error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	cert, err := verifyClient(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(fingerprint, fmt.Sprintf("%X", sha256.Sum256(cert.Raw))) {
		return errors.New("installer fingerprint does not match the embedded certificate")
	}
	if !selfSigned(cert) || cert.KeyUsage != x509.KeyUsageDigitalSignature {
		return errors.New("machine trust requires a self-signed signing-only certificate")
	}
	ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &cert.Raw[0], uint32(len(cert.Raw)))
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(ctx)
	first, err := addNew("TrustedPublisher", ctx)
	if err != nil {
		return err
	}
	root, err := addNew("ROOT", ctx)
	if err != nil {
		if first != nil {
			return errors.Join(err, windows.CertDeleteCertificateFromStore(first))
		}
		return err
	}
	if first != nil {
		windows.CertFreeCertificateContext(first)
	}
	if root != nil {
		windows.CertFreeCertificateContext(root)
	}
	return nil
}

// A nil context means the store already contained this certificate.
func addNew(name string, ctx *windows.CertContext) (*windows.CertContext, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM_W, 0, 0, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE|windows.CERT_STORE_OPEN_EXISTING_FLAG, uintptr(unsafe.Pointer(p)))
	runtime.KeepAlive(p)
	if err != nil {
		return nil, err
	}
	defer windows.CertCloseStore(store, 0)
	var added *windows.CertContext
	err = windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_NEW, &added)
	if errors.Is(err, syscall.Errno(windows.CRYPT_E_EXISTS)) {
		return nil, nil
	}
	return added, err
}
