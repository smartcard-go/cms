package tsa_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/cms/tsa"
)

func generateTSAChain(t *testing.T) (caCert *x509.Certificate, tsaCert *x509.Certificate, tsaKey *ecdsa.PrivateKey) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test TSA Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	tsaKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate TSA key: %v", err)
	}
	// RFC 3161 §2.3 requires ExtKeyUsageTimeStamping to be marked CRITICAL.
	ekuVal, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		t.Fatalf("marshal critical EKU: %v", err)
	}
	tsaTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test RFC3161 TSA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 37},
			Critical: true,
			Value:    ekuVal,
		}},
	}
	tsaDER, err := x509.CreateCertificate(rand.Reader, tsaTmpl, caCert, &tsaKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create TSA cert: %v", err)
	}
	tsaCert, err = x509.ParseCertificate(tsaDER)
	if err != nil {
		t.Fatalf("parse TSA cert: %v", err)
	}
	return caCert, tsaCert, tsaKey
}

func TestIssueAndVerifyAndHTTP(t *testing.T) {
	caCert, tsaCert, tsaKey := generateTSAChain(t)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != tsa.ContentTypeQuery {
			http.Error(w, "bad content type", http.StatusUnsupportedMediaType)
			return
		}
		reqDER, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respDER, err := tsa.Issue(reqDER, tsaCert, tsaKey, tsa.IssueOptions{
			Chain: []*x509.Certificate{caCert},
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", tsa.ContentTypeReply)
		_, _ = w.Write(respDER)
	}))
	defer srv.Close()

	payload := []byte("hello timestamped world")
	tok, err := tsa.Request(context.Background(), srv.URL, payload, tsa.RequestOptions{
		Hash:       crypto.SHA256,
		HTTPClient: srv.Client(),
		Roots:      roots,
	})
	if err != nil {
		t.Fatalf("tsa.Request failed: %v", err)
	}
	if tok.SignerCert == nil || tok.SignerCert.Subject.CommonName != "Test RFC3161 TSA" {
		t.Fatalf("unexpected TSA signer cert: %+v", tok.SignerCert)
	}
	if time.Since(tok.Info.GenTime).Abs() > time.Minute {
		t.Fatalf("unexpected GenTime: %v", tok.Info.GenTime)
	}

	// Tampered payload must fail verification.
	if _, err := tsa.VerifyToken(tok.Raw, []byte("tampered"), tsa.VerifyOptions{Roots: roots}); err == nil {
		t.Fatalf("expected verification failure on tampered payload")
	}
	// Wrong nonce must fail verification.
	if _, err := tsa.VerifyToken(tok.Raw, payload, tsa.VerifyOptions{Nonce: big.NewInt(999999)}); err == nil {
		t.Fatalf("expected verification failure on mismatched nonce")
	}

	// Embed timestamp as CMS unsigned attribute (RFC 3161 Appendix A).
	signedDER, err := cms.Sign(payload, tsaCert, tsaKey, cms.SignOptions{
		Detached: true,
		UnsignedAttrsFunc: func(sig []byte) ([]cms.Attribute, error) {
			sigTok, err := tsa.Request(context.Background(), srv.URL, sig, tsa.RequestOptions{
				HTTPClient: srv.Client(),
				Roots:      roots,
			})
			if err != nil {
				return nil, err
			}
			attr, err := tsa.SignatureTimestampAttribute(sigTok.Raw)
			if err != nil {
				return nil, err
			}
			return []cms.Attribute{attr}, nil
		},
	})
	if err != nil {
		t.Fatalf("cms.Sign with UnsignedAttrsFunc failed: %v", err)
	}

	sd, err := cms.Parse(signedDER)
	if err != nil {
		t.Fatalf("cms.Parse failed: %v", err)
	}
	if _, err := sd.Verify(cms.VerifyOptions{Content: payload}); err != nil {
		t.Fatalf("sd.Verify failed: %v", err)
	}
	attr, ok := sd.Signers[0].UnsignedAttribute(cms.OIDSignatureTimeStampToken)
	if !ok {
		t.Fatalf("missing id-aa-signatureTimeStampToken unsigned attribute")
	}
	if len(attr.Values) != 1 {
		t.Fatalf("expected 1 timestamp token value, got %d", len(attr.Values))
	}
	verifiedTok, err := tsa.VerifyToken(attr.Values[0].FullBytes, sd.Signers[0].Signature, tsa.VerifyOptions{
		Roots: roots,
	})
	if err != nil {
		t.Fatalf("VerifyToken on embedded signature timestamp failed: %v", err)
	}
	if verifiedTok.Info.GenTime.IsZero() {
		t.Fatalf("expected non-zero verified timestamp")
	}
}

func TestOpenSSLTSCrossValidation(t *testing.T) {
	opensslBin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}

	caCert, tsaCert, tsaKey := generateTSAChain(t)
	tmp := t.TempDir()

	dataPath := filepath.Join(tmp, "data.bin")
	data := []byte("RFC 3161 cross-validation payload for openssl ts -verify")
	if err := os.WriteFile(dataPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})
	caPath := filepath.Join(tmp, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Go builds request -> Go issues response -> OpenSSL verifies response!
	reqDER, nonce, err := tsa.BuildRequest(data, tsa.BuildOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatalf("BuildRequest: %v", err)
	}
	respDER, err := tsa.Issue(reqDER, tsaCert, tsaKey, tsa.IssueOptions{})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	tsrPath := filepath.Join(tmp, "reply.tsr")
	if err := os.WriteFile(tsrPath, respDER, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), opensslBin, "ts", "-verify", "-data", dataPath, "-in", tsrPath, "-CAfile", caPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("openssl ts -verify failed: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("Verification: OK")) {
		t.Fatalf("unexpected openssl ts -verify output:\n%s", out)
	}

	// 2. OpenSSL builds request -> Go issues response -> OpenSSL verifies AND Go verifies!
	tsqPath := filepath.Join(tmp, "openssl.tsq")
	if out, err := exec.CommandContext(t.Context(), opensslBin, "ts", "-query", "-data", dataPath, "-sha256", "-cert", "-out", tsqPath).CombinedOutput(); err != nil {
		t.Fatalf("openssl ts -query failed: %v\n%s", err, out)
	}
	osslReqDER, err := os.ReadFile(tsqPath)
	if err != nil {
		t.Fatal(err)
	}
	osslRespDER, err := tsa.Issue(osslReqDER, tsaCert, tsaKey, tsa.IssueOptions{})
	if err != nil {
		t.Fatalf("tsa.Issue on OpenSSL query: %v", err)
	}
	osslTsrPath := filepath.Join(tmp, "openssl.tsr")
	if err := os.WriteFile(osslTsrPath, osslRespDER, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), opensslBin, "ts", "-verify", "-queryfile", tsqPath, "-in", osslTsrPath, "-CAfile", caPath).CombinedOutput(); err != nil {
		t.Fatalf("openssl ts -verify (queryfile) failed: %v\n%s", err, out)
	}
	tok, err := tsa.ParseResponse(respDER)
	if err != nil {
		t.Fatalf("ParseResponse: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := tsa.VerifyToken(tok.Raw, data, tsa.VerifyOptions{Nonce: nonce, Roots: roots}); err != nil {
		t.Fatalf("VerifyToken: %v", err)
	}
}
