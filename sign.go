package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
)

// SignOptions are how [Sign] makes a SignedData.
type SignOptions struct {
	// ContentType is the content's type: OIDData where nil.
	ContentType asn1.ObjectIdentifier

	// Hash is the digest algorithm: SHA-256 where 0. An Ed25519 signer
	// uses SHA-512, as RFC 8419 has it.
	Hash crypto.Hash

	// PSS signs with RSASSA-PSS rather than PKCS #1 v1.5, an RSA key's
	// default, with a salt the hash's size.
	PSS bool

	// Detached leaves the content out of the SignedData.
	Detached bool

	// Attributes are signed attributes besides the content type and message
	// digest, which are always there.
	Attributes []Attribute

	// UnsignedAttributes are unsigned attributes attached to the SignerInfo
	// ([1] IMPLICIT UnsignedAttributes, RFC 5652 §5.3).
	UnsignedAttributes []Attribute

	// UnsignedAttrsFunc, when non-nil, is called after the signature value is
	// computed to produce additional unsigned attributes (such as an RFC 3161
	// signature timestamp token computed over the raw signature bytes).
	UnsignedAttrsFunc func(signature []byte) ([]Attribute, error)

	// Certificates are those to carry: the signer's where nil. Use
	// OmitCertificates for none.
	Certificates     []*x509.Certificate
	OmitCertificates bool
}

// Sign makes a ContentInfo holding a SignedData of content, signed by key,
// whose certificate is cert, as RFC 5652 §5 has it: with signed attributes,
// the signer identified by issuer and serial number.
func Sign(content []byte, cert *x509.Certificate, key crypto.Signer, opts SignOptions) ([]byte, error) { //nolint:gocritic // SignOptions is passed by value in the public API
	if err := validateSignInputs(cert, key, opts.Attributes); err != nil {
		return nil, err
	}
	contentType := opts.ContentType
	if contentType == nil {
		contentType = OIDData
	}
	h := opts.Hash
	if h == 0 {
		h = crypto.SHA256
	}
	if _, ok := key.Public().(ed25519.PublicKey); ok {
		h = crypto.SHA512
	}
	digestOID, ok := oidOf(h)
	if !ok {
		return nil, fmt.Errorf("cms: sign with %v, which this package does not take", h)
	}
	sigAlg, signerOpts, err := signatureAlgorithm(key.Public(), h, opts.PSS)
	if err != nil {
		return nil, err
	}

	hh := h.New()
	hh.Write(content)
	attrs, err := marshalAttributes(slices.Concat([]Attribute{
		mustAttribute(OIDContentType, contentType),
		mustAttribute(OIDMessageDigest, hh.Sum(nil)),
	}, opts.Attributes))
	if err != nil {
		return nil, err
	}

	signed := attrs
	if signerOpts.HashFunc() != 0 {
		hh = h.New()
		hh.Write(attrs)
		signed = hh.Sum(nil)
	}
	sig, err := key.Sign(rand.Reader, signed, signerOpts)
	if err != nil {
		return nil, fmt.Errorf("cms: sign: %w", err)
	}

	si, err := buildSignerInfo(cert, digestOID, attrs, sigAlg, sig, &opts)
	if err != nil {
		return nil, err
	}

	version := 1 // RFC 5652 §5.1: 3 for content that is not id-data
	if !contentType.Equal(OIDData) {
		version = 3
	}
	sd := signedData{
		Version:          version,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{{Algorithm: digestOID}},
		EncapContentInfo: encapsulatedContentInfo{EContentType: contentType},
		SignerInfos:      []signerInfo{si},
	}
	if !opts.Detached {
		sd.EncapContentInfo.EContent = content
		if sd.EncapContentInfo.EContent == nil {
			sd.EncapContentInfo.EContent = []byte{}
		}
	}
	if !opts.OmitCertificates {
		sd.Certificates = encodeCertificates(cert, opts.Certificates)
	}
	inner, err := asn1.Marshal(sd)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfo{
		ContentType: OIDSignedData,
		Content:     asn1.RawValue{Class: classContext, Tag: 0, IsCompound: true, Bytes: inner},
	})
}

func validateSignInputs(cert *x509.Certificate, key crypto.Signer, attrs []Attribute) error {
	if cert == nil {
		return errors.New("cms: sign with nil certificate")
	}
	if key == nil {
		return errors.New("cms: sign with nil key")
	}
	if eq, ok := cert.PublicKey.(interface {
		Equal(other crypto.PublicKey) bool
	}); !ok || !eq.Equal(key.Public()) {
		return errors.New("cms: certificate public key does not match signer key")
	}
	for _, a := range attrs {
		if a.Type.Equal(OIDContentType) || a.Type.Equal(OIDMessageDigest) {
			return fmt.Errorf("cms: attribute %v is managed by Sign and must not be supplied in Attributes", a.Type)
		}
	}
	return nil
}

func buildSignerInfo(
	cert *x509.Certificate,
	digestOID asn1.ObjectIdentifier,
	attrs []byte,
	sigAlg pkix.AlgorithmIdentifier,
	sig []byte,
	opts *SignOptions,
) (signerInfo, error) {
	unsigned := slices.Clone(opts.UnsignedAttributes)
	if opts.UnsignedAttrsFunc != nil {
		extra, err := opts.UnsignedAttrsFunc(sig)
		if err != nil {
			return signerInfo{}, fmt.Errorf("cms: unsigned attributes: %w", err)
		}
		unsigned = append(unsigned, extra...)
	}

	sid, err := asn1.Marshal(issuerAndSerialNumber{Issuer: asn1.RawValue{FullBytes: cert.RawIssuer}, SerialNumber: cert.SerialNumber})
	if err != nil {
		return signerInfo{}, err
	}
	si := signerInfo{
		Version:            1,
		SID:                asn1.RawValue{FullBytes: sid},
		DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: digestOID},
		SignedAttrs:        asn1.RawValue{Class: classContext, Tag: 0, IsCompound: true, Bytes: attrs[headerLength(attrs):]},
		SignatureAlgorithm: sigAlg,
		Signature:          sig,
	}
	if len(unsigned) > 0 {
		uattrs, err := marshalAttributes(unsigned)
		if err != nil {
			return signerInfo{}, fmt.Errorf("cms: marshal unsigned attributes: %w", err)
		}
		si.UnsignedAttrs = asn1.RawValue{Class: classContext, Tag: 1, IsCompound: true, Bytes: uattrs[headerLength(uattrs):]}
	}
	return si, nil
}

func encodeCertificates(leaf *x509.Certificate, certs []*x509.Certificate) asn1.RawValue {
	if certs == nil {
		certs = []*x509.Certificate{leaf}
	}
	var raws [][]byte
	for _, c := range certs {
		if c != nil {
			raws = append(raws, c.Raw)
		}
	}
	if len(raws) == 0 {
		return asn1.RawValue{}
	}
	slices.SortFunc(raws, bytes.Compare)
	return asn1.RawValue{Class: classContext, Tag: 0, IsCompound: true, Bytes: bytes.Join(raws, nil)}
}

// signatureAlgorithm is the algorithm identifier and signer options for a
// key's signature with h.
func signatureAlgorithm(pub crypto.PublicKey, h crypto.Hash, pss bool) (pkix.AlgorithmIdentifier, crypto.SignerOpts, error) {
	switch pub.(type) {
	case *rsa.PublicKey:
		if pss {
			params, err := pssParams(h)
			return pkix.AlgorithmIdentifier{Algorithm: oidRSASSAPSS, Parameters: asn1.RawValue{FullBytes: params}},
				&rsa.PSSOptions{Hash: h, SaltLength: rsa.PSSSaltLengthEqualsHash}, err
		}
		for _, a := range signatureAlgorithms {
			if a.scheme == schemePKCS1v15 && a.hash == h {
				return pkix.AlgorithmIdentifier{Algorithm: a.oid, Parameters: asn1.NullRawValue}, h, nil
			}
		}
	case *ecdsa.PublicKey:
		for _, a := range signatureAlgorithms {
			if a.scheme == schemeECDSA && a.hash == h {
				return pkix.AlgorithmIdentifier{Algorithm: a.oid}, h, nil
			}
		}
	case ed25519.PublicKey:
		return pkix.AlgorithmIdentifier{Algorithm: oidEd25519}, crypto.Hash(0), nil
	default:
		return pkix.AlgorithmIdentifier{}, nil, fmt.Errorf("cms: sign with a key of type %T", pub)
	}
	return pkix.AlgorithmIdentifier{}, nil, fmt.Errorf("cms: sign with %v and a key of type %T", h, pub)
}

// pssParams is RSASSA-PSS-params for h: MGF1 over h, a salt h's size.
func pssParams(h crypto.Hash) ([]byte, error) {
	oid, _ := oidOf(h)
	hash := pkix.AlgorithmIdentifier{Algorithm: oid}
	mgfHash, err := asn1.Marshal(hash)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(pssParameters{
		Hash:         hash,
		MGF:          pkix.AlgorithmIdentifier{Algorithm: oidMGF1, Parameters: asn1.RawValue{FullBytes: mgfHash}},
		SaltLength:   h.Size(),
		TrailerField: 1,
	})
}

// NewAttribute is an attribute of type t with the single value v, as
// asn1.Marshal encodes it.
func NewAttribute(t asn1.ObjectIdentifier, v any) (Attribute, error) {
	der, err := asn1.Marshal(v)
	if err != nil {
		return Attribute{}, err
	}
	return Attribute{Type: t, Values: []asn1.RawValue{{FullBytes: der}}}, nil
}

func mustAttribute(t asn1.ObjectIdentifier, v any) Attribute {
	a, err := NewAttribute(t, v)
	if err != nil {
		panic(err) // an object identifier or bytes always marshal
	}
	return a
}

// marshalAttributes is attrs as a DER SET OF, its elements in the order of
// their encodings, as DER sorts a SET OF.
func marshalAttributes(attrs []Attribute) ([]byte, error) {
	encoded := make([][]byte, 0, len(attrs))
	for _, a := range attrs {
		b, err := asn1.Marshal(attribute(a))
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, b)
	}
	slices.SortFunc(encoded, bytes.Compare)
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: bytes.Join(encoded, nil)})
}

// headerLength is the length of a DER element's tag and length.
func headerLength(der []byte) int {
	if len(der) < 2 || der[1] < 0x80 {
		return 2
	}
	return 2 + int(der[1]&0x7F)
}
