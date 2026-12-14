package cms_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
)

// namedCertificate is a self-signed certificate named name.
func namedCertificate(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// A SignedData of certificates alone: read back whole, in DER's order, and
// read by OpenSSL, as a .p7c file is.
func TestCertificatesOnly(t *testing.T) {
	a, b := namedCertificate(t, "A"), namedCertificate(t, "B")
	der, err := cms.CertificatesOnly(b, a)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := cms.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(sd.Signers) != 0 || sd.Content != nil || !sd.ContentType.Equal(cms.OIDData) || sd.Version != 1 {
		t.Errorf("a SignedData of version %d, content type %v, %d signers, content %x", sd.Version, sd.ContentType, len(sd.Signers), sd.Content)
	}
	want := []*x509.Certificate{a, b}
	slices.SortFunc(want, func(x, y *x509.Certificate) int { return bytes.Compare(x.Raw, y.Raw) })
	if !slices.EqualFunc(sd.Certificates, want, (*x509.Certificate).Equal) {
		t.Errorf("certificates %v, not %v in DER's order", sd.Certificates, want)
	}

	if openssl, err := exec.LookPath("openssl"); err == nil {
		path := filepath.Join(t.TempDir(), "certs.p7c")
		if err := os.WriteFile(path, der, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.CommandContext(t.Context(), openssl, "pkcs7", "-inform", "DER", "-in", path, "-print_certs", "-noout").CombinedOutput()
		norm := bytes.ReplaceAll(out, []byte(" = "), []byte("="))
		if err != nil || !bytes.Contains(norm, []byte("CN=A")) || !bytes.Contains(norm, []byte("CN=B")) {
			t.Errorf("openssl reads %s, %v", out, err)
		}
	}

	empty, err := cms.CertificatesOnly()
	if err != nil {
		t.Fatal(err)
	}
	if sd, err := cms.Parse(empty); err != nil || len(sd.Certificates) != 0 {
		t.Errorf("no certificates: %v, %v", sd, err)
	}
}
