package cms_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func certificateFile(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(read(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// OpenSSL made these: openssl cms -sign, with signing time and S/MIME
// capabilities among the signed attributes.
func TestVerifyWhatOpenSSLSigned(t *testing.T) {
	content := read(t, "content")
	for _, tc := range []struct{ file, cert string }{
		{"rsa-pkcs1v15.p7", "rsa.cer"},
		{"rsa-pss.p7", "rsa.cer"},
		{"ecdsa-detached.p7", "ecdsa.cer"},
		{"ed25519.p7", "ed25519.cer"},
		{"keyid.p7", "keyid.cer"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			sd, err := cms.Parse(read(t, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			signers, err := sd.Verify(cms.VerifyOptions{Content: content})
			if err != nil {
				t.Fatal(err)
			}
			if !signers[0].Equal(certificateFile(t, tc.cert)) {
				t.Errorf("signed by %v", signers[0].Subject)
			}
			if sd.Content != nil && !bytes.Equal(sd.Content, content) {
				t.Errorf("Content = %q", sd.Content)
			}
			if _, ok := sd.Signers[0].Attribute(cms.OIDSigningTime); !ok {
				t.Error("no signing time attribute")
			}
			if sd.Content == nil {
				if _, err := sd.Verify(cms.VerifyOptions{Content: []byte("hello, PIV!")}); !errors.Is(err, cms.ErrVerification) {
					t.Errorf("other content: %v, want ErrVerification", err)
				}
			}
		})
	}
}

func TestATamperedSignatureFails(t *testing.T) {
	der := read(t, "rsa-pkcs1v15.p7")
	sd, err := cms.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	sd.Signers[0].Signature[10] ^= 0x01
	if _, err := sd.Verify(cms.VerifyOptions{}); !errors.Is(err, cms.ErrVerification) {
		t.Errorf("Verify = %v, want ErrVerification", err)
	}
}

type key struct {
	name   string
	signer crypto.Signer
}

var keys = sync.OnceValue(func() []key {
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	return []key{{"RSA", r}, {"P-256", p256}, {"P-384", p384}, {"Ed25519", ed}}
})

func selfSigned(t *testing.T, k crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "signer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestSignAndVerify(t *testing.T) {
	content := []byte("signed content")
	for _, k := range keys() {
		cert := selfSigned(t, k.signer)
		for _, opts := range []cms.SignOptions{
			{},
			{Hash: crypto.SHA384, Detached: true},
			{Hash: crypto.SHA512, PSS: true},
			{Hash: crypto.SHA3_256},
		} {
			if opts.PSS {
				if _, ok := k.signer.(*rsa.PrivateKey); !ok {
					continue
				}
			}
			der, err := cms.Sign(content, cert, k.signer, opts)
			if err != nil {
				t.Fatalf("%s %+v: %v", k.name, opts, err)
			}
			sd, err := cms.Parse(der)
			if err != nil {
				t.Fatalf("%s %+v: %v", k.name, opts, err)
			}
			if opts.Detached != (sd.Content == nil) {
				t.Errorf("%s %+v: Content = %q", k.name, opts, sd.Content)
			}
			if _, err := sd.Verify(cms.VerifyOptions{Content: content}); err != nil {
				t.Errorf("%s %+v: %v", k.name, opts, err)
			}
			if _, err := sd.Verify(cms.VerifyOptions{Content: []byte("other")}); opts.Detached && !errors.Is(err, cms.ErrVerification) {
				t.Errorf("%s %+v: other content: %v", k.name, opts, err)
			}
		}
	}
}

// A profile's own content type: version 3, RFC 5652 §5.1, and the content
// type attribute must be it.
func TestAContentTypeOfItsOwn(t *testing.T) {
	k := keys()[1].signer
	cert := selfSigned(t, k)
	own := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 6, 1}
	der, err := cms.Sign([]byte("x"), cert, k, cms.SignOptions{ContentType: own, Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	sd, err := cms.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if sd.Version != 3 || !sd.ContentType.Equal(own) {
		t.Errorf("version %d, content type %v", sd.Version, sd.ContentType)
	}
	sd.ContentType = cms.OIDData
	if _, err := sd.Verify(cms.VerifyOptions{Content: []byte("x")}); !errors.Is(err, cms.ErrVerification) {
		t.Errorf("another content type: %v, want ErrVerification", err)
	}
}

func TestAttributes(t *testing.T) {
	k := keys()[1].signer
	cert := selfSigned(t, k)
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 6, 5}
	a, err := cms.NewAttribute(oid, cert.Subject.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	der, err := cms.Sign([]byte("x"), cert, k, cms.SignOptions{Attributes: []cms.Attribute{a}})
	if err != nil {
		t.Fatal(err)
	}
	sd, err := cms.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := sd.Signers[0].Attribute(oid)
	if !ok {
		t.Fatal("the attribute is missing")
	}
	var name pkix.RDNSequence
	if err := got.Unmarshal(&name); err != nil || name.String() != "CN=signer" {
		t.Errorf("the attribute holds %v, %v", name, err)
	}
	if _, err := sd.Verify(cms.VerifyOptions{}); err != nil {
		t.Error(err)
	}
}

func TestASignerWhoseCertificateIsLeftOut(t *testing.T) {
	k := keys()[2].signer
	cert := selfSigned(t, k)
	der, err := cms.Sign([]byte("x"), cert, k, cms.SignOptions{OmitCertificates: true})
	if err != nil {
		t.Fatal(err)
	}
	sd, err := cms.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(sd.Certificates) != 0 {
		t.Errorf("%d certificates", len(sd.Certificates))
	}
	if _, err := sd.Verify(cms.VerifyOptions{}); err == nil {
		t.Error("a signer without a certificate was verified")
	}
	if _, err := sd.Verify(cms.VerifyOptions{Certificates: []*x509.Certificate{cert}}); err != nil {
		t.Error(err)
	}
}

func TestSHA1IsRefused(t *testing.T) {
	k := keys()[0].signer
	if _, err := cms.Sign([]byte("x"), selfSigned(t, k), k, cms.SignOptions{Hash: crypto.SHA1}); err == nil {
		t.Error("SHA-1 was taken")
	}
}

func TestParseRefusesWhatIsNotSignedData(t *testing.T) {
	for name, der := range map[string][]byte{
		"nothing":       nil,
		"trailing data": append(read(t, "ed25519.p7"), 0x00),
		"a certificate": read(t, "rsa.cer"),
	} {
		if _, err := cms.Parse(der); !errors.Is(err, cms.ErrMalformed) {
			t.Errorf("%s: %v, want ErrMalformed", name, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, name := range []string{"rsa-pkcs1v15.p7", "rsa-pss.p7", "ecdsa-detached.p7", "ed25519.p7", "keyid.p7"} {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		sd, err := cms.Parse(der)
		if err != nil {
			return
		}
		_, _ = sd.Verify(cms.VerifyOptions{Content: []byte("x")})
	})
}
