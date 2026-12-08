package cms

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
)

// The ASN.1 of RFC 5652, as encoding/asn1 reads and writes it. Fields kept as
// asn1.RawValue are those whose exact bytes matter: the signed attributes,
// whose DER is what is signed, and the certificates.

// contentInfo is RFC 5652 §3's ContentInfo.
type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

// signedData is RFC 5652 §5.1's SignedData.
type signedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo encapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"` // [0] IMPLICIT CertificateSet
	CRLs             asn1.RawValue `asn1:"optional,tag:1"` // [1] IMPLICIT RevocationInfoChoices
	SignerInfos      []signerInfo  `asn1:"set"`
}

// encapsulatedContentInfo is RFC 5652 §5.2's EncapsulatedContentInfo. A
// detached signature leaves eContent out.
type encapsulatedContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     []byte `asn1:"explicit,optional,tag:0"`
}

// signerInfo is RFC 5652 §5.3's SignerInfo.
type signerInfo struct {
	Version            int
	SID                asn1.RawValue // IssuerAndSerialNumber, or [0] SubjectKeyIdentifier
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"` // [0] IMPLICIT SignedAttributes
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"` // [1] IMPLICIT UnsignedAttributes
}

// issuerAndSerialNumber is RFC 5652 §10.2.4's IssuerAndSerialNumber.
type issuerAndSerialNumber struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

// attribute is RFC 5652 §5.3's Attribute.
type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

// pssParameters is RFC 4055 §3.1's RSASSA-PSS-params.
type pssParameters struct {
	Hash         pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:0"`
	MGF          pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:1"`
	SaltLength   int                      `asn1:"explicit,optional,default:20,tag:2"`
	TrailerField int                      `asn1:"explicit,optional,default:1,tag:3"`
}

// The ASN.1 tags this package writes or checks by number.
const (
	tagSequence     = 0x30
	tagSet          = 0x31
	classContext    = 2
	tagSubjectKeyID = 0 // [0] SubjectKeyIdentifier in a SignerIdentifier
)
