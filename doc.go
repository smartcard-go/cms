// Package cms reads, verifies, and creates the SignedData structures of the
// Cryptographic Message Syntax (RFC 5652): content, encapsulated or detached,
// with a signature by each signer over the content's digest and signed
// attributes.
//
// Supported signature schemes are RSA PKCS #1 v1.5, RSASSA-PSS (RFC 4055),
// ECDSA (RFC 5758), and Ed25519 (RFC 8419), with SHA-2 and SHA-3 digests,
// using only the Go standard library. Legacy SHA-1, MD5, and BER encodings
// (such as indefinite lengths) are refused.
//
// # Architecture
//
//   - [Sign] creates a DER-encoded SignedData with a single signer.
//   - [CertificatesOnly] creates a degenerate SignedData carrying certificates
//     without signers (e.g. RFC 5280 .p7c bundles).
//   - [Parse] decodes a DER ContentInfo containing SignedData.
//   - [SignedData.Verify] checks every signer's attributes and signature and
//     returns the matched signer certificates for chain validation with
//     [x509.Certificate.Verify].
package cms
