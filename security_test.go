package cms_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
)

func testSelfSigned(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestVerifyRejectsEncapsulatedContentSubstitution(t *testing.T) {
	cert, key := testSelfSigned(t)
	der, err := cms.Sign([]byte("attacker payload"), cert, key, cms.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sd, err := cms.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sd.Verify(cms.VerifyOptions{Content: []byte("expected detached payload")}); !errors.Is(err, cms.ErrVerification) {
		t.Fatalf("Verify with mismatched Content = %v, want ErrVerification", err)
	}
	if _, err := sd.Verify(cms.VerifyOptions{Content: []byte("attacker payload")}); err != nil {
		t.Fatalf("Verify with matching Content = %v, want nil", err)
	}
}

func TestSignRejectsMismatchedCertAndDuplicateManagedAttrs(t *testing.T) {
	cert1, _ := testSelfSigned(t)
	cert2, key2 := testSelfSigned(t)

	if _, err := cms.Sign([]byte("hi"), cert1, key2, cms.SignOptions{}); err == nil {
		t.Fatal("Sign accepted mismatched cert and key")
	}

	dupAttr, err := cms.NewAttribute(cms.OIDMessageDigest, []byte("fake"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cms.Sign([]byte("hi"), cert2, key2, cms.SignOptions{Attributes: []cms.Attribute{dupAttr}}); err == nil {
		t.Fatal("Sign accepted caller-supplied OIDMessageDigest")
	}
}
