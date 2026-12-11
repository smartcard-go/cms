package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
)

// ErrVerification is a signature that does not verify: one made with
// another key, or over other content or attributes.
var ErrVerification = errors.New("cms: the signature does not verify")

// VerifyOptions are what [SignedData.Verify] takes besides the SignedData.
type VerifyOptions struct {
	// Content is the expected content for a detached signature. When the
	// SignedData encapsulates content and Content is also non-nil, Verify
	// requires the encapsulated content to match Content.
	Content []byte

	// Certificates are further certificates a signer's may be among, for a
	// SignedData that leaves its signers' out.
	Certificates []*x509.Certificate
}

// Verify checks every signer's signature over the content and returns each
// signer's certificate, in the order of Signers, as RFC 5652 §5.6 has it:
//
//   - where the signer has signed attributes, they hold a content type that
//     is the SignedData's, and a message digest that is the content's, and
//     the signature is over them;
//   - where it has none, the content is of type OIDData, and the signature
//     is over the content.
//
// The certificates are not validated: that is the caller's, with
// [x509.Certificate.Verify].
func (sd *SignedData) Verify(opts VerifyOptions) ([]*x509.Certificate, error) {
	if len(sd.Signers) == 0 {
		return nil, fmt.Errorf("%w: no signers", ErrMalformed)
	}
	if sd.Content != nil && opts.Content != nil && !bytes.Equal(sd.Content, opts.Content) {
		return nil, fmt.Errorf("%w: encapsulated content does not match expected content", ErrVerification)
	}
	content := sd.Content
	if content == nil {
		content = opts.Content
	}
	candidates := slices.Concat(sd.Certificates, opts.Certificates)
	signers := make([]*x509.Certificate, 0, len(sd.Signers))
	for i, s := range sd.Signers {
		if !digestListed(sd.DigestAlgorithms, s.DigestAlgorithm.Algorithm) {
			return nil, fmt.Errorf("%w: signer %d: digest algorithm %v not listed in SignedData.DigestAlgorithms", ErrMalformed, i, s.DigestAlgorithm.Algorithm)
		}
		cert := s.certificateOf(candidates)
		if cert == nil {
			return nil, fmt.Errorf("%w: signer %d: no certificate for it", ErrVerification, i)
		}
		if err := s.verify(sd.ContentType, content, cert); err != nil {
			return nil, fmt.Errorf("signer %d: %w", i, err)
		}
		signers = append(signers, cert)
	}
	return signers, nil
}

func digestListed(algs []pkix.AlgorithmIdentifier, want asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(algs, func(a pkix.AlgorithmIdentifier) bool {
		return a.Algorithm.Equal(want)
	})
}

func validNullOrEmpty(raw asn1.RawValue) bool {
	if len(raw.FullBytes) == 0 {
		return true
	}
	return raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagNull && !raw.IsCompound && len(raw.Bytes) == 0
}

func (s *SignerInfo) verify(contentType asn1.ObjectIdentifier, content []byte, cert *x509.Certificate) error {
	switch {
	case len(s.SubjectKeyID) > 0 && s.Version != 3:
		return fmt.Errorf("%w: subject key identifier signer must have version 3, got %d", ErrMalformed, s.Version)
	case len(s.SubjectKeyID) == 0 && s.Version != 1:
		return fmt.Errorf("%w: issuer and serial number signer must have version 1, got %d", ErrMalformed, s.Version)
	}
	if !validNullOrEmpty(s.DigestAlgorithm.Parameters) {
		return fmt.Errorf("%w: invalid parameters on digest algorithm %v", ErrMalformed, s.DigestAlgorithm.Algorithm)
	}
	h, ok := hashOf(s.DigestAlgorithm.Algorithm)
	if !ok {
		return fmt.Errorf("%w: unsupported digest algorithm %v", ErrMalformed, s.DigestAlgorithm.Algorithm)
	}
	signed := content
	if s.signedAttrs == nil {
		if !contentType.Equal(OIDData) {
			return fmt.Errorf("%w: content of type %v with no signed attributes", ErrMalformed, contentType)
		}
	} else {
		if err := s.checkAttributes(contentType, h, content); err != nil {
			return err
		}
		signed = s.signedAttrs
	}
	return verifySignature(cert.PublicKey, s.SignatureAlgorithm, h, signed, s.Signature)
}

// checkAttributes checks the content type and message digest attributes, RFC
// 5652 §11.1 and §11.2, rejecting duplicate occurrences of either attribute.
func (s *SignerInfo) checkAttributes(contentType asn1.ObjectIdentifier, h crypto.Hash, content []byte) error {
	ct, err := s.uniqueAttribute(OIDContentType, "content type")
	if err != nil {
		return err
	}
	var got asn1.ObjectIdentifier
	if err := ct.Unmarshal(&got); err != nil {
		return err
	}
	if !got.Equal(contentType) {
		return fmt.Errorf("%w: the content type attribute is %v, the content's %v", ErrVerification, got, contentType)
	}
	md, err := s.uniqueAttribute(OIDMessageDigest, "message digest")
	if err != nil {
		return err
	}
	var digest []byte
	if err := md.Unmarshal(&digest); err != nil {
		return err
	}
	hh := h.New()
	hh.Write(content)
	if subtle.ConstantTimeCompare(digest, hh.Sum(nil)) != 1 {
		return fmt.Errorf("%w: the message digest is not the content's", ErrVerification)
	}
	return nil
}

func (s *SignerInfo) uniqueAttribute(oid asn1.ObjectIdentifier, name string) (Attribute, error) {
	var found Attribute
	count := 0
	for _, a := range s.SignedAttributes {
		if a.Type.Equal(oid) {
			found = a
			count++
		}
	}
	switch count {
	case 0:
		return Attribute{}, fmt.Errorf("%w: no %s attribute", ErrMalformed, name)
	case 1:
		return found, nil
	default:
		return Attribute{}, fmt.Errorf("%w: duplicate %s attribute", ErrMalformed, name)
	}
}

// verifySignature checks sig over signed, by pub, as alg says, with h as the
// digest where the scheme hashes.
func verifySignature(pub crypto.PublicKey, alg pkix.AlgorithmIdentifier, h crypto.Hash, signed, sig []byte) error {
	sch, pss, err := schemeOf(alg, h)
	if err != nil {
		return err
	}
	if sch == schemeEd25519 {
		k, ok := pub.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(k, signed, sig) {
			return ErrVerification
		}
		return nil
	}
	hh := h.New()
	hh.Write(signed)
	digest := hh.Sum(nil)
	switch k := pub.(type) {
	case *rsa.PublicKey:
		switch sch {
		case schemePKCS1v15:
			err = rsa.VerifyPKCS1v15(k, h, digest, sig)
		case schemePSS:
			err = rsa.VerifyPSS(k, h, digest, sig, pss)
		default:
			return fmt.Errorf("%w: an RSA key and the algorithm %v", ErrVerification, alg.Algorithm)
		}
		if err != nil {
			return ErrVerification
		}
		return nil
	case *ecdsa.PublicKey:
		if sch != schemeECDSA || !ecdsa.VerifyASN1(k, digest, sig) {
			return ErrVerification
		}
		return nil
	}
	return fmt.Errorf("%w: a key of type %T", ErrVerification, pub)
}

// schemeOf is the signature scheme alg names, checking that a hash it names
// is h, and for PSS the options its parameters give.
func schemeOf(alg pkix.AlgorithmIdentifier, h crypto.Hash) (scheme, *rsa.PSSOptions, error) {
	for _, a := range signatureAlgorithms {
		if a.oid.Equal(alg.Algorithm) {
			if a.hash != h {
				return 0, nil, fmt.Errorf("%w: the signature algorithm %v with the digest %v", ErrMalformed, alg.Algorithm, h)
			}
			return a.scheme, nil, nil
		}
	}
	switch {
	case alg.Algorithm.Equal(oidRSAEncryption):
		return schemePKCS1v15, nil, nil
	case alg.Algorithm.Equal(oidECPublicKey):
		return schemeECDSA, nil, nil
	case alg.Algorithm.Equal(oidEd25519):
		if h != crypto.SHA512 {
			return 0, nil, fmt.Errorf("%w: Ed25519 requires SHA-512, not %v", ErrMalformed, h)
		}
		return schemeEd25519, nil, nil
	case alg.Algorithm.Equal(oidRSASSAPSS):
		opts, err := pssOptions(alg.Parameters, h)
		return schemePSS, opts, err
	}
	return 0, nil, fmt.Errorf("%w: a signature algorithm %v this package does not take", ErrMalformed, alg.Algorithm)
}

// pssOptions reads RSASSA-PSS-params, RFC 4055 §3.1: the hash must be h, and
// MGF1 over it, as crypto/rsa computes it.
func pssOptions(params asn1.RawValue, h crypto.Hash) (*rsa.PSSOptions, error) {
	var p pssParameters
	if err := unmarshal(params.FullBytes, &p); err != nil {
		return nil, err
	}
	hash, ok := hashOf(p.Hash.Algorithm)
	if p.Hash.Algorithm == nil {
		return nil, fmt.Errorf("%w: PSS with SHA-1, the default, which this package does not take", ErrMalformed)
	}
	if !ok || hash != h {
		return nil, fmt.Errorf("%w: PSS with the hash %v and the digest %v", ErrMalformed, p.Hash.Algorithm, h)
	}
	var mgfHash pkix.AlgorithmIdentifier
	if !p.MGF.Algorithm.Equal(oidMGF1) {
		return nil, fmt.Errorf("%w: PSS with the mask %v, not MGF1", ErrMalformed, p.MGF.Algorithm)
	}
	if err := unmarshal(p.MGF.Parameters.FullBytes, &mgfHash); err != nil {
		return nil, err
	}
	if m, ok := hashOf(mgfHash.Algorithm); !ok || m != h {
		return nil, fmt.Errorf("%w: PSS with MGF1 over %v, not the hash", ErrMalformed, mgfHash.Algorithm)
	}
	if p.SaltLength <= 0 {
		return nil, fmt.Errorf("%w: PSS with salt length %d", ErrMalformed, p.SaltLength)
	}
	if p.TrailerField != 1 {
		return nil, fmt.Errorf("%w: PSS with the trailer field %d", ErrMalformed, p.TrailerField)
	}
	return &rsa.PSSOptions{Hash: h, SaltLength: p.SaltLength}, nil
}
