# cms

[![ci](https://github.com/smartcard-go/cms/actions/workflows/ci.yaml/badge.svg)](https://github.com/smartcard-go/cms/actions/workflows/ci.yaml)
[![Go Reference](https://pkg.go.dev/badge/github.com/smartcard-go/cms.svg)](https://pkg.go.dev/github.com/smartcard-go/cms)

The SignedData of the Cryptographic Message Syntax, [RFC 5652](https://www.rfc-editor.org/rfc/rfc5652),
for Go: read it, verify it and make it, with the standard library alone. No
cgo and no dependencies.

```go
import "github.com/smartcard-go/cms"
```

It verifies and signs with RSA PKCS #1 v1.5, RSASSA-PSS ([RFC 4055](https://www.rfc-editor.org/rfc/rfc4055)),
ECDSA ([RFC 5758](https://www.rfc-editor.org/rfc/rfc5758)) and Ed25519
([RFC 8419](https://www.rfc-editor.org/rfc/rfc8419)), with SHA-2 and SHA-3
digests. SHA-1 and MD5 are refused. It is the CMS of the organization's PIV
SDK, where a card's CHUID, biometrics and Security Object are signed, but
nothing in it is particular to PIV.

> **Status:** version 0. The API may still change before v1.

## Use

### Verify

```go
sd, err := cms.Parse(der)
if err != nil { … }
signers, err := sd.Verify(cms.VerifyOptions{
	Content: content, // for a detached signature
})
```

`Verify` checks each signer as RFC 5652 §5.6 has it: the content type
attribute is the SignedData's, the message digest attribute is the content's,
and the signature over the signed attributes is good. It returns each
signer's certificate, which it does not validate: build its chain with
`x509.Certificate.Verify`, against your trust anchors. A failed check is
`cms.ErrVerification`; something unreadable, `cms.ErrMalformed`.

A SignedData that leaves its signer's certificate out is verified with
`VerifyOptions.Certificates`.

### Read attributes

```go
a, ok := sd.Signers[0].Attribute(cms.OIDSigningTime)
var t time.Time
err := a.Unmarshal(&t)
```

### Sign

```go
der, err := cms.Sign(content, cert, key, cms.SignOptions{
	ContentType: oid,           // a profile's own; id-data by default
	Hash:        crypto.SHA384, // SHA-256 by default
	Detached:    true,
	Attributes:  []cms.Attribute{attr}, // besides content type and message digest
})
```

`key` is any `crypto.Signer`: a key in memory, or one on a card.

### Bundle certificates

```go
der, err := cms.CertificatesOnly(certs...) // a .p7c: a CA's certificates, as RFC 5280 publishes them
```

A SignedData of certificates alone, with no content and no signers, the
degenerate case of RFC 5652 §5, which `Parse` reads back and OpenSSL reads as
PKCS #7.

## Interoperability

`testdata` holds signatures made by `openssl cms -sign` (RSA PKCS #1 v1.5,
RSA-PSS, ECDSA, detached, Ed25519, and a signer named by key identifier),
which the tests verify; and OpenSSL verifies what `Sign` makes.

The encoding is DER, as smart cards and most signers write SignedData; BER,
such as an indefinite length, is refused.

## Development

```
make vet        # go vet, for each platform
make test       # go test -race
make fuzz       # fuzz the parser; FUZZTIME=10m for longer
make lint       # golangci-lint
make tidy       # go mod tidy, for the library and for the tools
make release    # tag the next version on main and push it; BUMP=minor to choose
```
