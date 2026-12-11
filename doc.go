// Package cms reads, verifies, and creates the SignedData (RFC 5652),
// EnvelopedData (RFC 5652), and AuthEnvelopedData (RFC 5083) structures of the
// Cryptographic Message Syntax, using only the Go standard library.
//
// Supported signature schemes are RSA PKCS #1 v1.5, RSASSA-PSS (RFC 4055),
// ECDSA (RFC 5758), and Ed25519 (RFC 8419), with SHA-2 and SHA-3 digests.
// Supported encryption schemes are AES-256-CBC / AES-128-CBC (EnvelopedData)
// and AES-256-GCM / AES-128-GCM (AuthEnvelopedData), with RSAES-OAEP SHA-256
// (default), RSAES-PKCS1-v1_5, and RFC 5753 single-pass ECDH (P-256/P-384)
// with ANSI X9.63 KDF and RFC 3394 AES Key Wrap. Legacy SHA-1, MD5, and BER
// encodings (such as indefinite lengths) are refused.
//
// # Architecture
//
//   - [Sign] creates a DER-encoded SignedData with a single signer, optionally
//     carrying S/MIME attributes from [SigningTimeAttribute],
//     [SigningCertificateV2Attribute], and [SMIMECapabilitiesAttribute].
//   - [CertificatesOnly] creates a degenerate SignedData carrying certificates
//     without signers (e.g. RFC 5280 .p7c bundles).
//   - [Parse] decodes a DER ContentInfo containing SignedData.
//   - [SignedData.Verify] checks every signer's attributes and signature and
//     returns the matched signer certificates for chain validation with
//     [x509.Certificate.Verify].
//   - [Encrypt] creates a DER-encoded EnvelopedData or AuthEnvelopedData for
//     one or more recipient certificates.
//   - [ParseEnveloped] decodes an EnvelopedData or AuthEnvelopedData, and
//     [EnvelopedData.Decrypt] / [EnvelopedData.DecryptRecipient] decrypts it
//     with a [crypto.Decrypter] (RSA) or [KeyAgreement] (ECDH, including
//     hardware tokens).
//   - [ParseContentType] inspects a ContentInfo's outer OID without decoding
//     its inner payload.
package cms
