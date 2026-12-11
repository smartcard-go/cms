package cms_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
)

func ExampleSign() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Example Signer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		panic(err)
	}

	der, err := cms.Sign([]byte("hello world"), cert, key, cms.SignOptions{
		Hash: crypto.SHA256,
	})
	if err != nil {
		panic(err)
	}

	sd, err := cms.Parse(der)
	if err != nil {
		panic(err)
	}
	signers, err := sd.Verify(cms.VerifyOptions{})
	if err != nil {
		panic(err)
	}
	fmt.Printf("content=%q signer=%s\n", sd.Content, signers[0].Subject.CommonName)
	// Output:
	// content="hello world" signer=Example Signer
}

func BenchmarkSignVerifyECDSA(b *testing.B) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Bench"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		b.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		b.Fatal(err)
	}
	payload := []byte("benchmark signed data payload")
	opts := cms.SignOptions{Hash: crypto.SHA256}

	b.Run("Sign", func(b *testing.B) {
		for b.Loop() {
			if _, err := cms.Sign(payload, cert, key, opts); err != nil {
				b.Fatal(err)
			}
		}
	})

	der, err := cms.Sign(payload, cert, key, opts)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("ParseAndVerify", func(b *testing.B) {
		for b.Loop() {
			sd, err := cms.Parse(der)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := sd.Verify(cms.VerifyOptions{}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
