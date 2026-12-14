// Package tsa implements RFC 3161 / RFC 5816 Time-Stamp Protocol (TSP)
// requests, token issuance, HTTP client transport, and cryptographic
// verification on top of [github.com/smartcard-go/cms].
package tsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"time"

	"github.com/smartcard-go/cms"
)

const (
	// ContentTypeQuery is the MIME type for RFC 3161 timestamp requests.
	ContentTypeQuery = "application/timestamp-query"

	// ContentTypeReply is the MIME type for RFC 3161 timestamp responses.
	ContentTypeReply = "application/timestamp-reply"

	maxResponseBytes = 1 << 20 // 1 MiB cap on HTTP TSA replies
)

// DefaultPolicyOID is the default TSA policy OID used by [Issue] when
// [IssueOptions.Policy] is omitted.
var DefaultPolicyOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 59999, 1, 1}

// PKIStatus values from RFC 3161 §2.4.2.
const (
	StatusGranted                = 0
	StatusGrantedWithMods        = 1
	StatusRejection              = 2
	StatusWaiting                = 3
	StatusRevocationWarning      = 4
	StatusRevocationNotification = 5
)

var (
	// ErrMalformed indicates an invalid RFC 3161 ASN.1 structure.
	ErrMalformed = errors.New("tsa: malformed")

	// ErrRejected indicates that the TSA returned a non-granted PKIStatus.
	ErrRejected = errors.New("tsa: request rejected")

	// ErrVerification indicates that a TimeStampToken failed verification.
	ErrVerification = errors.New("tsa: verification failed")
)

// MessageImprint is RFC 3161 §2.4.1's MessageImprint.
type MessageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

// TimeStampReq is RFC 3161 §2.4.1's TimeStampReq.
type TimeStampReq struct {
	Version        int
	MessageImprint MessageImprint
	ReqPolicy      asn1.ObjectIdentifier `asn1:"optional"`
	Nonce          *big.Int              `asn1:"optional"`
	CertReq        bool                  `asn1:"optional,default:false"`
	Extensions     []pkix.Extension      `asn1:"optional,tag:0"`
}

// PKIStatusInfo is RFC 3161 §2.4.2's PKIStatusInfo.
type PKIStatusInfo struct {
	Status       int
	StatusString []string       `asn1:"optional,utf8"`
	FailInfo     asn1.BitString `asn1:"optional"`
}

// TimeStampResp is RFC 3161 §2.4.2's TimeStampResp.
type TimeStampResp struct {
	Status         PKIStatusInfo
	TimeStampToken asn1.RawValue `asn1:"optional"`
}

// Accuracy is RFC 3161 §2.4.2's Accuracy.
type Accuracy struct {
	Seconds int `asn1:"optional"`
	Millis  int `asn1:"optional,tag:0"`
	Micros  int `asn1:"optional,tag:1"`
}

// TSTInfo is RFC 3161 §2.4.2's TSTInfo.
type TSTInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint MessageImprint
	SerialNumber   *big.Int
	GenTime        time.Time        `asn1:"generalized"`
	Accuracy       Accuracy         `asn1:"optional"`
	Ordering       bool             `asn1:"optional,default:false"`
	Nonce          *big.Int         `asn1:"optional"`
	TSA            asn1.RawValue    `asn1:"optional,explicit,tag:0"`
	Extensions     []pkix.Extension `asn1:"optional,tag:1"`
}

// Token is a parsed RFC 3161 TimeStampToken (a CMS SignedData whose
// encapsulated content is a DER-encoded [TSTInfo]).
type Token struct {
	// Raw is the DER-encoded CMS ContentInfo (TimeStampToken).
	Raw []byte

	// SignedData is the parsed CMS SignedData wrapper.
	SignedData *cms.SignedData

	// Info is the parsed TSTInfo payload.
	Info TSTInfo

	// SignerCert is the verified TSA signing certificate (populated by
	// [VerifyToken] and [Request]).
	SignerCert *x509.Certificate
}

// BuildOptions configures [BuildRequest].
type BuildOptions struct {
	// Hash selects the message imprint digest algorithm (default: SHA-256).
	Hash crypto.Hash

	// Policy optionally requests a specific TSA policy OID.
	Policy asn1.ObjectIdentifier

	// Nonce optionally supplies a caller-chosen nonce. When nil and NoNonce is
	// false, BuildRequest generates a random 64-bit positive nonce.
	Nonce *big.Int

	// NoNonce omits the nonce field from the request.
	NoNonce bool

	// OmitCertReq sets certReq=false. By default certReq=true so the TSA
	// embeds its signing certificate chain in the token.
	OmitCertReq bool
}

// BuildRequest constructs a DER-encoded RFC 3161 TimeStampReq over data and
// returns the encoded request together with the nonce used (if any).
func BuildRequest(data []byte, opts BuildOptions) (reqDER []byte, nonce *big.Int, err error) {
	h := opts.Hash
	if h == 0 {
		h = crypto.SHA256
	}
	oid, ok := cms.DigestOID(h)
	if !ok {
		return nil, nil, fmt.Errorf("tsa: unsupported digest algorithm %v", h)
	}
	hh := h.New()
	hh.Write(data)

	nonce = opts.Nonce
	if nonce == nil && !opts.NoNonce {
		nonce, err = randomNonce()
		if err != nil {
			return nil, nil, fmt.Errorf("tsa: generate nonce: %w", err)
		}
	}

	req := TimeStampReq{
		Version: 1,
		MessageImprint: MessageImprint{
			HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
			HashedMessage: hh.Sum(nil),
		},
		ReqPolicy: opts.Policy,
		Nonce:     nonce,
		CertReq:   !opts.OmitCertReq,
	}
	reqDER, err = asn1.Marshal(req)
	if err != nil {
		return nil, nil, fmt.Errorf("tsa: marshal request: %w", err)
	}
	return reqDER, nonce, nil
}

// ParseRequest decodes a DER-encoded RFC 3161 TimeStampReq.
func ParseRequest(der []byte) (*TimeStampReq, error) {
	var req TimeStampReq
	rest, err := asn1.Unmarshal(der, &req)
	if err != nil {
		return nil, fmt.Errorf("%w: request: %w", ErrMalformed, err)
	}
	if len(rest) > 0 {
		return nil, fmt.Errorf("%w: request: %d trailing bytes", ErrMalformed, len(rest))
	}
	if req.Version != 1 {
		return nil, fmt.Errorf("%w: request version %d, want 1", ErrMalformed, req.Version)
	}
	h, ok := cms.DigestHash(req.MessageImprint.HashAlgorithm.Algorithm)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported message imprint digest %v", ErrMalformed, req.MessageImprint.HashAlgorithm.Algorithm)
	}
	if len(req.MessageImprint.HashedMessage) != h.Size() {
		return nil, fmt.Errorf("%w: message imprint length %d does not match %v (%d)", ErrMalformed, len(req.MessageImprint.HashedMessage), h, h.Size())
	}
	return &req, nil
}

// IssueOptions configures [Issue].
type IssueOptions struct {
	// Policy is the TSA policy OID written to TSTInfo (default: [DefaultPolicyOID]).
	Policy asn1.ObjectIdentifier

	// SerialNumber is the unique serial number for the token. When nil, a
	// random 64-bit positive integer is generated.
	SerialNumber *big.Int

	// Time is the timestamp value written to TSTInfo.GenTime (default: time.Now().UTC()).
	Time time.Time

	// Hash is the digest algorithm used by the TSA's CMS signature (default: SHA-256).
	Hash crypto.Hash

	// Chain lists extra certificates (e.g. intermediate/CA certs) to include
	// alongside the TSA signing certificate when certReq is true.
	Chain []*x509.Certificate
}

// Issue processes a DER-encoded RFC 3161 TimeStampReq and produces a
// DER-encoded RFC 3161 TimeStampResp signed by (tsaCert, tsaKey).
//
// The issued token carries an RFC 5816 SigningCertificateV2 signed attribute
// and is compatible with OpenSSL ("openssl ts -verify") and PAdES validators.
func Issue(reqDER []byte, tsaCert *x509.Certificate, tsaKey crypto.Signer, opts IssueOptions) ([]byte, error) {
	if tsaCert == nil || tsaKey == nil {
		return nil, errors.New("tsa: signing certificate and key are required")
	}
	req, err := ParseRequest(reqDER)
	if err != nil {
		return nil, err
	}

	policy := opts.Policy
	if len(policy) == 0 {
		if len(req.ReqPolicy) > 0 {
			policy = req.ReqPolicy
		} else {
			policy = DefaultPolicyOID
		}
	}
	serial := opts.SerialNumber
	if serial == nil {
		serial, err = randomNonce()
		if err != nil {
			return nil, fmt.Errorf("tsa: generate serial: %w", err)
		}
	}
	genTime := opts.Time
	if genTime.IsZero() {
		genTime = time.Now()
	}
	genTime = genTime.UTC().Truncate(time.Second)

	tst := TSTInfo{
		Version:        1,
		Policy:         policy,
		MessageImprint: req.MessageImprint,
		SerialNumber:   serial,
		GenTime:        genTime,
		Nonce:          req.Nonce,
	}
	tstDER, err := asn1.Marshal(tst)
	if err != nil {
		return nil, fmt.Errorf("tsa: marshal TSTInfo: %w", err)
	}

	scv2, err := signingCertificateV2Attr(tsaCert)
	if err != nil {
		return nil, fmt.Errorf("tsa: signingCertificateV2: %w", err)
	}

	certs := make([]*x509.Certificate, 0, 1+len(opts.Chain))
	certs = append(certs, tsaCert)
	certs = append(certs, opts.Chain...)

	tokenDER, err := cms.Sign(tstDER, tsaCert, tsaKey, cms.SignOptions{
		ContentType:      cms.OIDTSTInfo,
		Hash:             opts.Hash,
		Detached:         false,
		Attributes:       []cms.Attribute{scv2},
		Certificates:     certs,
		OmitCertificates: !req.CertReq,
	})
	if err != nil {
		return nil, fmt.Errorf("tsa: sign token: %w", err)
	}

	resp := TimeStampResp{
		Status:         PKIStatusInfo{Status: StatusGranted},
		TimeStampToken: asn1.RawValue{FullBytes: tokenDER},
	}
	respDER, err := asn1.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("tsa: marshal response: %w", err)
	}
	return respDER, nil
}

// ParseResponse decodes a DER-encoded RFC 3161 TimeStampResp, validates that
// its PKIStatus is granted or grantedWithMods, and returns the parsed [Token].
func ParseResponse(respDER []byte) (*Token, error) {
	var resp TimeStampResp
	rest, err := asn1.Unmarshal(respDER, &resp)
	if err != nil {
		return nil, fmt.Errorf("%w: response: %w", ErrMalformed, err)
	}
	if len(rest) > 0 {
		return nil, fmt.Errorf("%w: response: %d trailing bytes", ErrMalformed, len(rest))
	}
	if resp.Status.Status != StatusGranted && resp.Status.Status != StatusGrantedWithMods {
		return nil, fmt.Errorf("%w: status=%d %v", ErrRejected, resp.Status.Status, resp.Status.StatusString)
	}
	if len(resp.TimeStampToken.FullBytes) == 0 {
		return nil, fmt.Errorf("%w: response missing TimeStampToken", ErrMalformed)
	}
	return ParseToken(resp.TimeStampToken.FullBytes)
}

// ParseToken parses a DER-encoded CMS ContentInfo carrying an RFC 3161
// TimeStampToken without verifying its signature or message imprint.
func ParseToken(tokenDER []byte) (*Token, error) {
	sd, err := cms.Parse(tokenDER)
	if err != nil {
		return nil, fmt.Errorf("%w: cms: %w", ErrMalformed, err)
	}
	if !sd.ContentType.Equal(cms.OIDTSTInfo) {
		return nil, fmt.Errorf("%w: encapsulated content type is %v, want id-ct-TSTInfo (%v)", ErrMalformed, sd.ContentType, cms.OIDTSTInfo)
	}
	if len(sd.Content) == 0 {
		return nil, fmt.Errorf("%w: empty encapsulated TSTInfo", ErrMalformed)
	}
	var info TSTInfo
	rest, err := asn1.Unmarshal(sd.Content, &info)
	if err != nil {
		return nil, fmt.Errorf("%w: TSTInfo: %w", ErrMalformed, err)
	}
	if len(rest) > 0 {
		return nil, fmt.Errorf("%w: TSTInfo: %d trailing bytes", ErrMalformed, len(rest))
	}
	if info.Version != 1 {
		return nil, fmt.Errorf("%w: TSTInfo version %d, want 1", ErrMalformed, info.Version)
	}
	rawCopy := make([]byte, len(tokenDER))
	copy(rawCopy, tokenDER)
	return &Token{
		Raw:        rawCopy,
		SignedData: sd,
		Info:       info,
	}, nil
}

// VerifyOptions configures [VerifyToken].
type VerifyOptions struct {
	// Nonce, when non-nil, requires TSTInfo.Nonce to match exactly.
	Nonce *big.Int

	// Roots, when non-nil, verifies the TSA signing certificate chain against
	// Roots with ExtKeyUsageTimeStamping at TSTInfo.GenTime (or CurrentTime if
	// set).
	Roots *x509.CertPool

	// Intermediates are additional intermediate certificates for chain building.
	Intermediates *x509.CertPool

	// Certificates are extra candidate TSA signer certificates when the token
	// does not embed its own signing certificate.
	Certificates []*x509.Certificate

	// CurrentTime overrides the verification time for certificate chain
	// validation. When zero, TSTInfo.GenTime is used.
	CurrentTime time.Time
}

// VerifyToken parses and cryptographically verifies an RFC 3161 TimeStampToken
// against data:
//
//  1. CMS SignedData signature verification over encapsulated TSTInfo.
//  2. MessageImprint digest verification against data (constant-time compare).
//  3. Nonce equality check when opts.Nonce is non-nil.
//  4. Optional X.509 trust chain verification requiring
//     [x509.ExtKeyUsageTimeStamping] when opts.Roots is non-nil.
func VerifyToken(tokenDER, data []byte, opts VerifyOptions) (*Token, error) {
	tok, err := ParseToken(tokenDER)
	if err != nil {
		return nil, err
	}
	signers, err := tok.SignedData.Verify(cms.VerifyOptions{
		Certificates: opts.Certificates,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: cms verify: %w", ErrVerification, err)
	}
	if len(signers) != 1 {
		return nil, fmt.Errorf("%w: expected 1 TSA signer, got %d", ErrVerification, len(signers))
	}
	tok.SignerCert = signers[0]

	// Check MessageImprint against data.
	h, ok := cms.DigestHash(tok.Info.MessageImprint.HashAlgorithm.Algorithm)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported message imprint digest %v", ErrVerification, tok.Info.MessageImprint.HashAlgorithm.Algorithm)
	}
	hh := h.New()
	hh.Write(data)
	want := hh.Sum(nil)
	if subtle.ConstantTimeCompare(want, tok.Info.MessageImprint.HashedMessage) != 1 {
		return nil, fmt.Errorf("%w: message imprint mismatch", ErrVerification)
	}

	// Check nonce if requested.
	if opts.Nonce != nil {
		if tok.Info.Nonce == nil || tok.Info.Nonce.Cmp(opts.Nonce) != 0 {
			return nil, fmt.Errorf("%w: nonce mismatch", ErrVerification)
		}
	}

	// Verify X.509 chain if roots are supplied.
	if opts.Roots != nil {
		intermediates := x509.NewCertPool()
		for _, c := range tok.SignedData.Certificates {
			if !bytes.Equal(c.Raw, tok.SignerCert.Raw) {
				intermediates.AddCert(c)
			}
		}
		if opts.Intermediates != nil {
			// Copy not needed when caller supplies a dedicated pool; verify
			// with embedded certs first, falling back to caller intermediates.
			intermediates = opts.Intermediates
			for _, c := range tok.SignedData.Certificates {
				if !bytes.Equal(c.Raw, tok.SignerCert.Raw) {
					intermediates.AddCert(c)
				}
			}
		}
		verifyTime := opts.CurrentTime
		if verifyTime.IsZero() {
			verifyTime = tok.Info.GenTime
		}
		if _, err := tok.SignerCert.Verify(x509.VerifyOptions{
			Roots:         opts.Roots,
			Intermediates: intermediates,
			CurrentTime:   verifyTime,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		}); err != nil {
			return nil, fmt.Errorf("%w: TSA certificate chain: %w", ErrVerification, err)
		}
	}

	return tok, nil
}

// RequestOptions configures [Request].
type RequestOptions struct {
	// Hash selects the message imprint digest algorithm (default: SHA-256).
	Hash crypto.Hash

	// Policy optionally requests a specific TSA policy OID.
	Policy asn1.ObjectIdentifier

	// HTTPClient overrides the HTTP client used for the TSA POST request.
	// When nil, a default client with a 30-second timeout is used.
	HTTPClient *http.Client

	// Roots, when non-nil, verifies the returned TSA certificate chain.
	Roots *x509.CertPool
}

// Request sends an RFC 3161 TimeStampReq over HTTP(S) to tsaURL for data,
// verifies the returned TimeStampToken (imprint, nonce, CMS signature, and
// optional trust chain), and returns the verified [Token].
func Request(ctx context.Context, tsaURL string, data []byte, opts RequestOptions) (*Token, error) {
	u, err := url.Parse(tsaURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("tsa: invalid TSA URL %q (must be http or https)", tsaURL)
	}
	reqDER, nonce, err := BuildRequest(data, BuildOptions{
		Hash:   opts.Hash,
		Policy: opts.Policy,
	})
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, tsaURL, bytes.NewReader(reqDER))
	if err != nil {
		return nil, fmt.Errorf("tsa: build HTTP request: %w", err)
	}
	httpReq.Header.Set("Content-Type", ContentTypeQuery)
	httpReq.Header.Set("Accept", ContentTypeReply)

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("tsa: HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tsa: HTTP status %d from %s", resp.StatusCode, u.Host)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("tsa: read HTTP response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("tsa: response exceeds %d bytes", maxResponseBytes)
	}

	tok, err := ParseResponse(body)
	if err != nil {
		return nil, err
	}
	return VerifyToken(tok.Raw, data, VerifyOptions{
		Nonce: nonce,
		Roots: opts.Roots,
	})
}

// SignatureTimestampAttribute wraps a DER-encoded RFC 3161 TimeStampToken as
// a CMS unsigned attribute (id-aa-signatureTimeStampToken, RFC 3161 Appendix A)
// suitable for [cms.SignOptions.UnsignedAttributes] or
// [cms.SignOptions.UnsignedAttrsFunc].
func SignatureTimestampAttribute(tokenDER []byte) (cms.Attribute, error) {
	if _, err := ParseToken(tokenDER); err != nil {
		return cms.Attribute{}, err
	}
	raw := make([]byte, len(tokenDER))
	copy(raw, tokenDER)
	return cms.Attribute{
		Type:   cms.OIDSignatureTimeStampToken,
		Values: []asn1.RawValue{{FullBytes: raw}},
	}, nil
}

func randomNonce() (*big.Int, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	b[0] &= 0x7f // ensure positive integer
	if b[0] == 0 {
		b[0] = 1
	}
	return new(big.Int).SetBytes(b[:]), nil
}

// RFC 5035 / RFC 5816 SigningCertificateV2 for SHA-256 TSA certificates.
type essSigningCertificateV2 struct {
	Certs []essCertIDv2
}

type essCertIDv2 struct {
	CertHash     []byte
	IssuerSerial essIssuerSerial `asn1:"optional"`
}

type essIssuerSerial struct {
	Issuer       []asn1.RawValue
	SerialNumber *big.Int
}

func signingCertificateV2Attr(cert *x509.Certificate) (cms.Attribute, error) {
	sum := sha256.Sum256(cert.Raw)
	dirName := asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        4,
		IsCompound: true,
		Bytes:      cert.RawIssuer,
	}
	scv2 := essSigningCertificateV2{
		Certs: []essCertIDv2{{
			CertHash: sum[:],
			IssuerSerial: essIssuerSerial{
				Issuer:       []asn1.RawValue{dirName},
				SerialNumber: cert.SerialNumber,
			},
		}},
	}
	return cms.NewAttribute(cms.OIDSigningCertificateV2, scv2)
}
