// Package cms reads, verifies and makes the SignedData of the Cryptographic
// Message Syntax, RFC 5652: content, signed or detached, with a signature by
// each signer over the content's digest and the attributes that go with it.
//
// It verifies RSA PKCS #1 v1.5 and RSASSA-PSS (RFC 4055), ECDSA (RFC 5758)
// and Ed25519 (RFC 8419) signatures, with SHA-2 and SHA-3 digests, using
// the standard library alone. SHA-1 and MD5 are refused. Verifying a
// signature does not validate the signer's certificate: build its chain with
// [x509.Certificate.Verify], from the certificate [SignedData.Verify]
// returns.
//
// The encoding is DER, as RFC 5652 has signed attributes encoded and as
// smart cards and most signers write SignedData. A BER encoding, such as an
// indefinite length, is refused.
package cms

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

// ErrMalformed is a SignedData this package cannot read.
var ErrMalformed = errors.New("cms: malformed")

// SignedData is a parsed SignedData, RFC 5652 §5.1.
type SignedData struct {
	// Version is the syntax version: 1, 3, 4 or 5.
	Version int

	// DigestAlgorithms are the digest algorithms its signers use.
	DigestAlgorithms []pkix.AlgorithmIdentifier

	// ContentType is the encapsulated content's type: OIDData, or another
	// such as a profile's own.
	ContentType asn1.ObjectIdentifier

	// Content is the encapsulated content, or nil where the signature is
	// detached and the content is the caller's.
	Content []byte

	// Certificates are those it carries, which may hold the signers'.
	Certificates []*x509.Certificate

	// Signers are its signers' information.
	Signers []*SignerInfo
}

// SignerInfo is one signer's information, RFC 5652 §5.3.
type SignerInfo struct {
	// Version is 1 for a signer identified by issuer and serial number, 3
	// for one identified by subject key identifier.
	Version int

	// Issuer and SerialNumber identify the signer's certificate, where
	// Version is 1: Issuer is its issuer's DER.
	Issuer       []byte
	SerialNumber *big.Int

	// SubjectKeyID identifies the signer's certificate, where Version is 3.
	SubjectKeyID []byte

	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte

	// SignedAttributes and UnsignedAttributes are the attributes, the
	// signed ones covered by the signature.
	SignedAttributes   []Attribute
	UnsignedAttributes []Attribute

	// signedAttrs is the signed attributes' DER, as SET OF: what is signed.
	signedAttrs []byte
}

// Attribute is an attribute, RFC 5652 §5.3: a type and its values, each
// DER.
type Attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue
}

// Attribute is the signer's signed attribute of type t.
func (s *SignerInfo) Attribute(t asn1.ObjectIdentifier) (Attribute, bool) {
	for _, a := range s.SignedAttributes {
		if a.Type.Equal(t) {
			return a, true
		}
	}
	return Attribute{}, false
}

// Unmarshal decodes the attribute's single value into out, as
// asn1.Unmarshal does. An attribute of more or fewer values than one fails.
func (a Attribute) Unmarshal(out any) error {
	if len(a.Values) != 1 {
		return fmt.Errorf("%w: attribute %v has %d values, not one", ErrMalformed, a.Type, len(a.Values))
	}
	rest, err := asn1.Unmarshal(a.Values[0].FullBytes, out)
	if err != nil {
		return fmt.Errorf("%w: attribute %v: %w", ErrMalformed, a.Type, err)
	}
	if len(rest) > 0 {
		return fmt.Errorf("%w: attribute %v: trailing data", ErrMalformed, a.Type)
	}
	return nil
}

// Parse reads a ContentInfo holding a SignedData, RFC 5652 §3 and §5.
func Parse(der []byte) (*SignedData, error) {
	var ci contentInfo
	if err := unmarshal(der, &ci); err != nil {
		return nil, err
	}
	if !ci.ContentType.Equal(OIDSignedData) {
		return nil, fmt.Errorf("%w: content of type %v, not SignedData", ErrMalformed, ci.ContentType)
	}
	var sd signedData
	if err := unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, err
	}
	out := &SignedData{
		Version:          sd.Version,
		DigestAlgorithms: sd.DigestAlgorithms,
		ContentType:      sd.EncapContentInfo.EContentType,
		Content:          sd.EncapContentInfo.EContent,
	}
	if len(sd.Certificates.Bytes) > 0 {
		certs, err := x509.ParseCertificates(sd.Certificates.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: certificates: %w", ErrMalformed, err)
		}
		out.Certificates = certs
	}
	for i := range sd.SignerInfos {
		s, err := parseSignerInfo(&sd.SignerInfos[i])
		if err != nil {
			return nil, fmt.Errorf("signer %d: %w", i, err)
		}
		out.Signers = append(out.Signers, s)
	}
	return out, nil
}

// unmarshal is asn1.Unmarshal of all of der.
func unmarshal(der []byte, out any) error {
	rest, err := asn1.Unmarshal(der, out)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if len(rest) > 0 {
		return fmt.Errorf("%w: %d bytes after it", ErrMalformed, len(rest))
	}
	return nil
}

func parseSignerInfo(si *signerInfo) (*SignerInfo, error) {
	s := &SignerInfo{
		Version:            si.Version,
		DigestAlgorithm:    si.DigestAlgorithm,
		SignatureAlgorithm: si.SignatureAlgorithm,
		Signature:          si.Signature,
	}
	switch {
	case si.SID.Class == asn1.ClassUniversal && si.SID.Tag == asn1.TagSequence:
		var ias issuerAndSerialNumber
		if err := unmarshal(si.SID.FullBytes, &ias); err != nil {
			return nil, err
		}
		s.Issuer, s.SerialNumber = ias.Issuer.FullBytes, ias.SerialNumber
	case si.SID.Class == classContext && si.SID.Tag == tagSubjectKeyID:
		if si.SID.IsCompound || len(si.SID.Bytes) == 0 {
			return nil, fmt.Errorf("%w: empty or compound subject key identifier", ErrMalformed)
		}
		s.SubjectKeyID = si.SID.Bytes
	default:
		return nil, fmt.Errorf("%w: a signer identifier of class %d, tag %d", ErrMalformed, si.SID.Class, si.SID.Tag)
	}
	var err error
	if len(si.SignedAttrs.FullBytes) > 0 {
		// What is signed is the attributes as SET OF, RFC 5652 §5.4: the
		// same DER as the [0] IMPLICIT field, but for its tag.
		s.signedAttrs = append([]byte{tagSet}, si.SignedAttrs.FullBytes[1:]...)
		if s.SignedAttributes, err = parseAttributes(s.signedAttrs); err != nil {
			return nil, err
		}
	}
	if len(si.UnsignedAttrs.FullBytes) > 0 {
		unsigned := append([]byte{tagSet}, si.UnsignedAttrs.FullBytes[1:]...)
		if s.UnsignedAttributes, err = parseAttributes(unsigned); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func parseAttributes(set []byte) ([]Attribute, error) {
	var attrs []attribute
	if _, err := asn1.UnmarshalWithParams(set, &attrs, "set"); err != nil {
		return nil, fmt.Errorf("%w: attributes: %w", ErrMalformed, err)
	}
	out := make([]Attribute, 0, len(attrs))
	for _, a := range attrs {
		out = append(out, Attribute(a))
	}
	return out, nil
}

// certificateOf is the certificate among certs that s names.
func (s *SignerInfo) certificateOf(certs []*x509.Certificate) *x509.Certificate {
	for _, c := range certs {
		if c == nil {
			continue
		}
		switch {
		case len(s.SubjectKeyID) > 0:
			if bytes.Equal(c.SubjectKeyId, s.SubjectKeyID) {
				return c
			}
		case s.SerialNumber != nil && c.SerialNumber != nil:
			if bytes.Equal(c.RawIssuer, s.Issuer) && c.SerialNumber.Cmp(s.SerialNumber) == 0 {
				return c
			}
		}
	}
	return nil
}
