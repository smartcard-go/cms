package cms_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
)

func makeTestCert(t *testing.T, cn string, key any) (*x509.Certificate, any) {
	t.Helper()
	var pub any
	switch k := key.(type) {
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	default:
		t.Fatalf("unsupported key %T", key)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        pkix.Name{CommonName: cn},
		EmailAddresses: []string{cn + "@example.com"},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(24 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageKeyAgreement,
		SubjectKeyId:   serial.Bytes(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestEnvelopedAndAuthEnvelopedRoundTrip(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	rsaCert, _ := makeTestCert(t, "alice-rsa", rsaKey)
	p256Cert, _ := makeTestCert(t, "bob-p256", p256Key)
	p384Cert, _ := makeTestCert(t, "carol-p384", p384Key)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherCert, _ := makeTestCert(t, "eve", otherKey)

	plaintext := []byte("From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Secret\r\n\r\nHello S/MIME over PIV!\r\n")

	for _, tc := range []struct {
		name string
		opts cms.EncryptOptions
	}{
		{"AES256CBC+OAEP", cms.EncryptOptions{Cipher: cms.AES256CBC}},
		{"AES128CBC+OAEP", cms.EncryptOptions{Cipher: cms.AES128CBC}},
		{"AES256CBC+PKCS1v15", cms.EncryptOptions{Cipher: cms.AES256CBC, UsePKCS1v15: true}},
		{"AES256GCM+OAEP", cms.EncryptOptions{Cipher: cms.AES256GCM}},
		{"AES128GCM+OAEP", cms.EncryptOptions{Cipher: cms.AES128GCM}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der, err := cms.Encrypt(plaintext, []*x509.Certificate{rsaCert, p256Cert, p384Cert}, tc.opts)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}

			ct, err := cms.ParseContentType(der)
			if err != nil {
				t.Fatalf("ParseContentType: %v", err)
			}
			wantCT := cms.OIDEnvelopedData
			if tc.opts.Cipher == cms.AES256GCM || tc.opts.Cipher == cms.AES128GCM {
				wantCT = cms.OIDAuthEnvelopedData
			}
			if !ct.Equal(wantCT) {
				t.Fatalf("ContentType = %v, want %v", ct, wantCT)
			}

			env, err := cms.ParseEnveloped(der)
			if err != nil {
				t.Fatalf("ParseEnveloped: %v", err)
			}
			if len(env.Recipients) != 3 {
				t.Fatalf("len(Recipients) = %d, want 3", len(env.Recipients))
			}

			// Every intended recipient decrypts identically (including pure *ecdh.PrivateKey KeyAgreement).
			p256ECDH, _ := p256Key.ECDH()
			for _, recip := range []struct {
				name string
				cert *x509.Certificate
				key  any
			}{
				{"RSA", rsaCert, rsaKey},
				{"P256-ECDH", p256Cert, p256ECDH},
				{"P384-ECDSA", p384Cert, p384Key},
			} {
				got, err := env.Decrypt(recip.cert, recip.key)
				if err != nil {
					t.Fatalf("Decrypt(%s): %v", recip.name, err)
				}
				if !bytes.Equal(got, plaintext) {
					t.Fatalf("Decrypt(%s) mismatch: got %q", recip.name, got)
				}
			}

			// Unintended recipient must fail with ErrDecrypt.
			if _, err := env.Decrypt(otherCert, otherKey); !errors.Is(err, cms.ErrDecrypt) {
				t.Fatalf("Decrypt(other) = %v, want ErrDecrypt", err)
			}
		})
	}
}

func TestAuthEnvelopedDetectsTampering(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert, _ := makeTestCert(t, "tamper", key)

	der, err := cms.Encrypt([]byte("authenticated payload"), []*x509.Certificate{cert}, cms.EncryptOptions{
		Cipher: cms.AES256GCM,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Flip the last byte (inside the GCM authentication tag).
	der[len(der)-1] ^= 0x01
	env, err := cms.ParseEnveloped(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Decrypt(cert, key); !errors.Is(err, cms.ErrDecrypt) {
		t.Fatalf("expected ErrDecrypt on tampered GCM tag, got %v", err)
	}
}

func TestSMIMESignedAttributes(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert, _ := makeTestCert(t, "signer", key)

	st, err := cms.SigningTimeAttribute(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := cms.SigningCertificateV2Attribute(cert)
	if err != nil {
		t.Fatal(err)
	}
	caps, err := cms.SMIMECapabilitiesAttribute()
	if err != nil {
		t.Fatal(err)
	}

	content := []byte("signed email body")
	der, err := cms.Sign(content, cert, key, cms.SignOptions{
		Hash:       crypto.SHA256,
		Detached:   true,
		Attributes: []cms.Attribute{st, sc, caps},
	})
	if err != nil {
		t.Fatalf("Sign with S/MIME attributes: %v", err)
	}
	sd, err := cms.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sd.Verify(cms.VerifyOptions{Content: content}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	si := sd.Signers[0]
	for _, oid := range []struct {
		name string
		oid  []int
	}{
		{"SigningTime", cms.OIDSigningTime},
		{"SigningCertificateV2", cms.OIDSigningCertificateV2},
		{"SMIMECapabilities", cms.OIDSMIMECapabilities},
	} {
		if _, ok := si.Attribute(oid.oid); !ok {
			t.Errorf("missing signed attribute %s", oid.name)
		}
	}
}

func TestOpenSSL3EnvelopedInterop(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()

	writePair := func(prefix string, cert *x509.Certificate, key any) (certPath, keyPath string) {
		certPath = filepath.Join(dir, prefix+".crt")
		keyPath = filepath.Join(dir, prefix+".key")
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
			t.Fatal(err)
		}
		return certPath, keyPath
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaCert, _ := makeTestCert(t, "ossl-rsa", rsaKey)
	p256Cert, _ := makeTestCert(t, "ossl-p256", p256Key)
	p384Cert, _ := makeTestCert(t, "ossl-p384", p384Key)

	rsaCertPath, rsaKeyPath := writePair("rsa", rsaCert, rsaKey)
	p256CertPath, p256KeyPath := writePair("p256", p256Cert, p256Key)
	p384CertPath, p384KeyPath := writePair("p384", p384Cert, p384Key)

	msg := []byte("Cross-check with OpenSSL 3 CMS EnvelopedData & AuthEnvelopedData!\r\n")
	msgPath := filepath.Join(dir, "msg.txt")
	if err := os.WriteFile(msgPath, msg, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Go Encrypt -> OpenSSL Decrypt (RSA-OAEP, P-256 ECDH, P-384 ECDH; CBC & GCM).
	for _, tc := range []struct {
		name     string
		cert     *x509.Certificate
		certPath string
		keyPath  string
		opts     cms.EncryptOptions
	}{
		{"Go->OSSL RSA-OAEP AES256CBC", rsaCert, rsaCertPath, rsaKeyPath, cms.EncryptOptions{Cipher: cms.AES256CBC}},
		{"Go->OSSL RSA-PKCS1v15 AES128CBC", rsaCert, rsaCertPath, rsaKeyPath, cms.EncryptOptions{Cipher: cms.AES128CBC, UsePKCS1v15: true}},
		{"Go->OSSL RSA-OAEP AES256GCM", rsaCert, rsaCertPath, rsaKeyPath, cms.EncryptOptions{Cipher: cms.AES256GCM}},
		{"Go->OSSL P256 AES256CBC", p256Cert, p256CertPath, p256KeyPath, cms.EncryptOptions{Cipher: cms.AES256CBC}},
		{"Go->OSSL P256 AES128CBC", p256Cert, p256CertPath, p256KeyPath, cms.EncryptOptions{Cipher: cms.AES128CBC}},
		{"Go->OSSL P256 AES256GCM", p256Cert, p256CertPath, p256KeyPath, cms.EncryptOptions{Cipher: cms.AES256GCM}},
		{"Go->OSSL P384 AES256CBC", p384Cert, p384CertPath, p384KeyPath, cms.EncryptOptions{Cipher: cms.AES256CBC}},
		{"Go->OSSL P384 AES256GCM", p384Cert, p384CertPath, p384KeyPath, cms.EncryptOptions{Cipher: cms.AES256GCM}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der, err := cms.Encrypt(msg, []*x509.Certificate{tc.cert}, tc.opts)
			if err != nil {
				t.Fatalf("cms.Encrypt: %v", err)
			}
			inPath := filepath.Join(dir, "go.p7m")
			if err := os.WriteFile(inPath, der, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "openssl", "cms", "-decrypt", "-binary", "-inform", "DER", "-in", inPath, "-recip", tc.certPath, "-inkey", tc.keyPath)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("openssl cms -decrypt failed: %v\n%s", err, out)
			}
			if !bytes.Equal(out, msg) {
				t.Fatalf("decrypted mismatch: got %q, want %q", out, msg)
			}
		})
	}

	// 2. OpenSSL Encrypt -> Go Decrypt (RSA PKCS#1 v1.5, RSA-OAEP SHA-256, P-256 ECDH, P-384 ECDH; CBC & GCM).
	for _, tc := range []struct {
		name     string
		cert     *x509.Certificate
		key      any
		osslArgs []string
	}{
		{
			"OSSL->Go RSA-PKCS1v15 AES256CBC", rsaCert, rsaKey,
			[]string{"cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-cbc", "-in", msgPath, rsaCertPath},
		},
		{
			"OSSL->Go RSA-OAEP AES256GCM", rsaCert, rsaKey,
			[]string{"cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm", "-in", msgPath, "-recip", rsaCertPath, "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256"},
		},
		{
			"OSSL->Go P256 AES256CBC", p256Cert, p256Key,
			[]string{"cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-cbc", "-in", msgPath, "-recip", p256CertPath, "-keyopt", "ecdh_kdf_md:sha256"},
		},
		{
			"OSSL->Go P256 AES256GCM", p256Cert, p256Key,
			[]string{"cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm", "-in", msgPath, "-recip", p256CertPath, "-keyopt", "ecdh_kdf_md:sha256"},
		},
		{
			"OSSL->Go P384 AES256GCM", p384Cert, p384Key,
			[]string{"cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm", "-in", msgPath, "-recip", p384CertPath, "-keyopt", "ecdh_kdf_md:sha384"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "openssl", tc.osslArgs...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("openssl cms -encrypt failed: %v\n%s", err, stderr.String())
			}
			env, err := cms.ParseEnveloped(stdout.Bytes())
			if err != nil {
				t.Fatalf("ParseEnveloped: %v", err)
			}
			got, err := env.Decrypt(tc.cert, tc.key)
			if err != nil {
				t.Fatalf("env.Decrypt: %v", err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("decrypted mismatch: got %q, want %q", got, msg)
			}
		})
	}

	// 3. Go Sign with S/MIME attributes -> OpenSSL Verify.
	t.Run("Go->OSSL SignedData with SMIME attributes", func(t *testing.T) {
		st, err := cms.SigningTimeAttribute(time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		sc, err := cms.SigningCertificateV2Attribute(p256Cert)
		if err != nil {
			t.Fatal(err)
		}
		caps, err := cms.SMIMECapabilitiesAttribute()
		if err != nil {
			t.Fatal(err)
		}
		sigDER, err := cms.Sign(msg, p256Cert, p256Key, cms.SignOptions{
			Hash:       crypto.SHA256,
			Detached:   true,
			Attributes: []cms.Attribute{st, sc, caps},
		})
		if err != nil {
			t.Fatalf("cms.Sign: %v", err)
		}
		sigPath := filepath.Join(dir, "go.p7s")
		if err := os.WriteFile(sigPath, sigDER, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", sigPath, "-content", msgPath, "-noverify", "-out", os.DevNull)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl cms -verify failed: %v\n%s", err, out)
		}
	})
}
