package cms

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"
)

// SigningTimeAttribute constructs an RFC 5652 §11.3 signing-time signed
// attribute. Times from 1950 through 2049 use UTCTime; others use
// GeneralizedTime.
func SigningTimeAttribute(t time.Time) (Attribute, error) {
	t = t.UTC().Truncate(time.Second)
	var der []byte
	var err error
	if t.Year() >= 1950 && t.Year() <= 2049 {
		der, err = asn1.MarshalWithParams(t, "utc")
	} else {
		der, err = asn1.MarshalWithParams(t, "generalized")
	}
	if err != nil {
		return Attribute{}, err
	}
	return Attribute{
		Type:   OIDSigningTime,
		Values: []asn1.RawValue{{FullBytes: der}},
	}, nil
}

type signingCertificateV2 struct {
	Certs []essCertIDv2
}

type essCertIDv2 struct {
	// HashAlgorithm defaults to SHA-256 per RFC 5035 §4 and is omitted in DER.
	CertHash     []byte
	IssuerSerial essIssuerSerial `asn1:"optional"`
}

type essIssuerSerial struct {
	Issuer       []asn1.RawValue // GeneralNames: [4] EXPLICIT Name
	SerialNumber *big.Int
}

// SigningCertificateV2Attribute constructs an RFC 5035 signing-certificate-v2
// signed attribute binding cert's SHA-256 digest and issuer/serial to the
// signature.
func SigningCertificateV2Attribute(cert *x509.Certificate) (Attribute, error) {
	if cert == nil {
		return Attribute{}, errors.New("cms: signing certificate v2 requires non-nil certificate")
	}
	sum := sha256.Sum256(cert.Raw)
	dirName := asn1.RawValue{
		Class:      classContext,
		Tag:        4, // directoryName [4] EXPLICIT Name
		IsCompound: true,
		Bytes:      cert.RawIssuer,
	}
	sc := signingCertificateV2{
		Certs: []essCertIDv2{{
			CertHash: sum[:],
			IssuerSerial: essIssuerSerial{
				Issuer:       []asn1.RawValue{dirName},
				SerialNumber: cert.SerialNumber,
			},
		}},
	}
	der, err := asn1.Marshal(sc)
	if err != nil {
		return Attribute{}, err
	}
	return Attribute{
		Type:   OIDSigningCertificateV2,
		Values: []asn1.RawValue{{FullBytes: der}},
	}, nil
}

// SMIMECapabilitiesAttribute constructs an RFC 8551 §2.5.2 sMIMECapabilities
// signed attribute advertising AES-256-GCM, AES-256-CBC, AES-128-GCM,
// AES-128-CBC, SHA-256, SHA-384, and SHA-512 in preference order.
func SMIMECapabilitiesAttribute() (Attribute, error) {
	caps := []pkix.AlgorithmIdentifier{
		{Algorithm: oidAES256GCM},
		{Algorithm: oidAES256CBC},
		{Algorithm: oidAES128GCM},
		{Algorithm: oidAES128CBC},
		{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}}, // SHA-256
		{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}}, // SHA-384
		{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}}, // SHA-512
	}
	der, err := asn1.Marshal(caps)
	if err != nil {
		return Attribute{}, err
	}
	return Attribute{
		Type:   OIDSMIMECapabilities,
		Values: []asn1.RawValue{{FullBytes: der}},
	}, nil
}
