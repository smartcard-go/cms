package cms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestSecurityVerificationEdgeCases(t *testing.T) {
	t.Parallel()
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

	if _, err := Sign([]byte("hi"), nil, key, SignOptions{}); err == nil {
		t.Error("Sign accepted nil cert")
	}
	if _, err := Sign([]byte("hi"), cert, nil, SignOptions{}); err == nil {
		t.Error("Sign accepted nil key")
	}
	if _, err := CertificatesOnly(cert, nil); err == nil {
		t.Error("CertificatesOnly accepted nil cert")
	}

	// Duplicate content-type signed attribute must be rejected.
	s := &SignerInfo{
		SignedAttributes: []Attribute{
			mustAttribute(OIDContentType, OIDData),
			mustAttribute(OIDContentType, OIDData),
		},
	}
	if err := s.checkAttributes(OIDData, crypto.SHA256, []byte("hi")); !errors.Is(err, ErrMalformed) {
		t.Errorf("duplicate content-type = %v, want ErrMalformed", err)
	}

	// Ed25519 with non-SHA-512 digest must be rejected.
	if _, _, err := schemeOf(pkix.AlgorithmIdentifier{Algorithm: oidEd25519}, crypto.SHA256); !errors.Is(err, ErrMalformed) {
		t.Errorf("Ed25519 with SHA-256 = %v, want ErrMalformed", err)
	}

	// RSASSA-PSS with SaltLength <= 0 must be rejected (avoiding PSSSaltLengthAuto / EqualsHash sentinel).
	sha256OID, _ := oidOf(crypto.SHA256)
	for _, sl := range []int{0, -1} {
		mgfParams, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: sha256OID})
		raw, _ := asn1.Marshal(pssParameters{
			Hash:         pkix.AlgorithmIdentifier{Algorithm: sha256OID},
			MGF:          pkix.AlgorithmIdentifier{Algorithm: oidMGF1, Parameters: asn1.RawValue{FullBytes: mgfParams}},
			SaltLength:   sl,
			TrailerField: 1,
		})
		if _, err := pssOptions(asn1.RawValue{FullBytes: raw}, crypto.SHA256); !errors.Is(err, ErrMalformed) {
			t.Errorf("PSS saltLength %d = %v, want ErrMalformed", sl, err)
		}
	}

	// Empty [0] SubjectKeyIdentifier must be rejected.
	if _, err := parseSignerInfo(&signerInfo{
		SID: asn1.RawValue{Class: classContext, Tag: tagSubjectKeyID, Bytes: []byte{}},
	}); !errors.Is(err, ErrMalformed) {
		t.Errorf("empty SubjectKeyID = %v, want ErrMalformed", err)
	}
}
