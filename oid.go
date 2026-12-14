package cms

import (
	"crypto"
	"encoding/asn1"

	// The hashes a SignedData may name, registered with crypto.
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
)

// Content types, RFC 5652 §4–§6, RFC 5083, and RFC 3161 §2.4.2.
var (
	OIDData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	OIDSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	OIDEnvelopedData     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	OIDTSTInfo           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	OIDAuthEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 23}
)

// Attributes, RFC 5652 §11, RFC 3161 Appendix A, RFC 5035, and RFC 8551 §2.5.2.
var (
	OIDContentType             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	OIDMessageDigest           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	OIDSigningTime             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	OIDSMIMECapabilities       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 15}
	OIDSignatureTimeStampToken = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
	OIDSigningCertificateV2    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
)

// Signature, encryption, key transport, and key agreement algorithms.
var (
	oidRSAEncryption     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAESOAEP         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
	oidRSASSAPSS         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidPSpecified        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 9}
	oidECPublicKey       = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidCurveP256         = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidCurveP384         = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidECDHStdSHA256KDF  = asn1.ObjectIdentifier{1, 3, 132, 1, 11, 1}
	oidECDHStdSHA384KDF  = asn1.ObjectIdentifier{1, 3, 132, 1, 11, 2}
	oidECDHStdSHA512KDF  = asn1.ObjectIdentifier{1, 3, 132, 1, 11, 3}
	oidAES128CBC         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES128Wrap        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 5}
	oidAES128GCM         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 6}
	oidAES192Wrap        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 25}
	oidAES256CBC         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidAES256Wrap        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 45}
	oidAES256GCM         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 46}
	oidEd25519           = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidSHA224WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 14}
	oidSHA256WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidSHA3256WithRSA    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 14}
	oidSHA3384WithRSA    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 15}
	oidSHA3512WithRSA    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 16}
	oidECDSAWithSHA224   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 1}
	oidECDSAWithSHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidECDSAWithSHA3_256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 10}
	oidECDSAWithSHA3_384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 11}
	oidECDSAWithSHA3_512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 12}
)

// digests are the digest algorithms this package takes, by object identifier,
// NIST's under 2.16.840.1.101.3.4.2. SHA-1 and MD5 are not among them.
var digests = []struct {
	oid  asn1.ObjectIdentifier
	hash crypto.Hash
}{
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, crypto.SHA256},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}, crypto.SHA384},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}, crypto.SHA512},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}, crypto.SHA224},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 8}, crypto.SHA3_256},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 9}, crypto.SHA3_384},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 10}, crypto.SHA3_512},
}

// DigestHash returns the crypto.Hash corresponding to a supported digest OID.
func DigestHash(oid asn1.ObjectIdentifier) (crypto.Hash, bool) { return hashOf(oid) }

// DigestOID returns the ASN.1 OID for a supported digest hash.
func DigestOID(h crypto.Hash) (asn1.ObjectIdentifier, bool) { return oidOf(h) }

func hashOf(oid asn1.ObjectIdentifier) (crypto.Hash, bool) {
	for _, d := range digests {
		if d.oid.Equal(oid) {
			return d.hash, true
		}
	}
	return 0, false
}

func oidOf(h crypto.Hash) (asn1.ObjectIdentifier, bool) {
	for _, d := range digests {
		if d.hash == h {
			return d.oid, true
		}
	}
	return nil, false
}

// signatureAlgorithms are the algorithm identifiers that name a hash as well
// as a signature scheme: the hash must be the digest algorithm's.
var signatureAlgorithms = []struct {
	oid    asn1.ObjectIdentifier
	scheme scheme
	hash   crypto.Hash
}{
	{oidSHA224WithRSA, schemePKCS1v15, crypto.SHA224},
	{oidSHA256WithRSA, schemePKCS1v15, crypto.SHA256},
	{oidSHA384WithRSA, schemePKCS1v15, crypto.SHA384},
	{oidSHA512WithRSA, schemePKCS1v15, crypto.SHA512},
	{oidSHA3256WithRSA, schemePKCS1v15, crypto.SHA3_256},
	{oidSHA3384WithRSA, schemePKCS1v15, crypto.SHA3_384},
	{oidSHA3512WithRSA, schemePKCS1v15, crypto.SHA3_512},
	{oidECDSAWithSHA224, schemeECDSA, crypto.SHA224},
	{oidECDSAWithSHA256, schemeECDSA, crypto.SHA256},
	{oidECDSAWithSHA384, schemeECDSA, crypto.SHA384},
	{oidECDSAWithSHA512, schemeECDSA, crypto.SHA512},
	{oidECDSAWithSHA3_256, schemeECDSA, crypto.SHA3_256},
	{oidECDSAWithSHA3_384, schemeECDSA, crypto.SHA3_384},
	{oidECDSAWithSHA3_512, schemeECDSA, crypto.SHA3_512},
}

// scheme is a signature scheme.
type scheme int

const (
	schemePKCS1v15 scheme = iota + 1
	schemePSS
	schemeECDSA
	schemeEd25519
)
