package cms

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"slices"
)

// CertificatesOnly is a SignedData that carries certs and nothing else: no
// content and no signers, the degenerate case of RFC 5652 §5, in which
// RFC 5280 §4.2.2.1 has a CA's certificates published, as a .p7c file. The
// certificates are in the order DER sorts a SET OF.
func CertificatesOnly(certs ...*x509.Certificate) ([]byte, error) {
	raws := make([][]byte, 0, len(certs))
	for _, c := range certs {
		if c == nil {
			return nil, errors.New("cms: nil certificate")
		}
		raws = append(raws, c.Raw)
	}
	slices.SortFunc(raws, bytes.Compare)
	sd := signedData{
		Version:          1,
		EncapContentInfo: encapsulatedContentInfo{EContentType: OIDData},
	}
	if len(raws) > 0 {
		sd.Certificates = asn1.RawValue{Class: classContext, Tag: 0, IsCompound: true, Bytes: bytes.Join(raws, nil)}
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
