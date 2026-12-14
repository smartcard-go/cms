package cms

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// ErrDecrypt is returned when EnvelopedData or AuthEnvelopedData decryption
// fails (no matching recipient, key unwrap failure, MAC mismatch, or padding
// error).
var ErrDecrypt = errors.New("cms: decrypt failed")

// ContentCipher identifies the symmetric content-encryption algorithm used for
// EnvelopedData (CBC) or AuthEnvelopedData (GCM).
type ContentCipher int

const (
	// AES256CBC encrypts using RFC 5652 EnvelopedData with AES-256-CBC (default).
	AES256CBC ContentCipher = iota
	// AES128CBC encrypts using RFC 5652 EnvelopedData with AES-128-CBC.
	AES128CBC
	// AES256GCM encrypts using RFC 5083 AuthEnvelopedData with AES-256-GCM.
	AES256GCM
	// AES128GCM encrypts using RFC 5083 AuthEnvelopedData with AES-128-GCM.
	AES128GCM
)

// String returns the canonical algorithm name of c.
func (c ContentCipher) String() string {
	switch c {
	case AES256CBC:
		return "aes256-cbc"
	case AES128CBC:
		return "aes128-cbc"
	case AES256GCM:
		return "aes256-gcm"
	case AES128GCM:
		return "aes128-gcm"
	default:
		return fmt.Sprintf("cipher(%d)", int(c))
	}
}

func (c ContentCipher) keyLen() int {
	switch c {
	case AES128CBC, AES128GCM:
		return 16
	default:
		return 32
	}
}

func (c ContentCipher) isGCM() bool {
	return c == AES256GCM || c == AES128GCM
}

func (c ContentCipher) oid() (asn1.ObjectIdentifier, error) {
	switch c {
	case AES256CBC:
		return oidAES256CBC, nil
	case AES128CBC:
		return oidAES128CBC, nil
	case AES256GCM:
		return oidAES256GCM, nil
	case AES128GCM:
		return oidAES128GCM, nil
	default:
		return nil, fmt.Errorf("cms: unsupported content cipher %v", c)
	}
}

func cipherFromOID(oid asn1.ObjectIdentifier) (ContentCipher, bool) {
	switch {
	case oid.Equal(oidAES256CBC):
		return AES256CBC, true
	case oid.Equal(oidAES128CBC):
		return AES128CBC, true
	case oid.Equal(oidAES256GCM):
		return AES256GCM, true
	case oid.Equal(oidAES128GCM):
		return AES128GCM, true
	default:
		return 0, false
	}
}

// KeyAgreement computes an ECDH shared secret with a peer's ephemeral public
// key. *ecdh.PrivateKey satisfies KeyAgreement directly; hardware tokens such
// as *piv.Key can implement it via a thin adapter without exporting private
// key material.
type KeyAgreement interface {
	ECDH(remote *ecdh.PublicKey) ([]byte, error)
}

// EncryptOptions configures [Encrypt].
type EncryptOptions struct {
	// ContentType is the encrypted content's type: OIDData where nil.
	ContentType asn1.ObjectIdentifier

	// Cipher selects AES-256-CBC (default), AES-128-CBC, AES-256-GCM, or
	// AES-128-GCM. GCM ciphers emit RFC 5083 AuthEnvelopedData; CBC ciphers
	// emit RFC 5652 EnvelopedData.
	Cipher ContentCipher

	// UsePKCS1v15 selects legacy RSAES-PKCS1-v1_5 key transport instead of the
	// default RSAES-OAEP with SHA-256.
	UsePKCS1v15 bool
}

// RecipientType classifies a CMS RecipientInfo.
type RecipientType int

const (
	RecipientKeyTrans RecipientType = iota + 1 // KeyTransRecipientInfo (RSA)
	RecipientKeyAgree                          // KeyAgreeRecipientInfo (ECDH)
)

// String formats t as a human-readable recipient type.
func (t RecipientType) String() string {
	switch t {
	case RecipientKeyTrans:
		return "KeyTrans"
	case RecipientKeyAgree:
		return "KeyAgree"
	default:
		return "Unknown"
	}
}

// RecipientInfo describes one encrypted recipient entry in an [EnvelopedData].
type RecipientInfo struct {
	Type                   RecipientType
	Issuer                 []byte
	SerialNumber           *big.Int
	SubjectKeyID           []byte
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier

	// KeyTrans fields.
	encryptedKey []byte

	// KeyAgree fields.
	originatorPub *ecdh.PublicKey
	ukm           []byte
	keyWrapOID    asn1.ObjectIdentifier
	kdfHash       crypto.Hash
}

// MatchesCertificate reports whether r targets cert (by IssuerAndSerialNumber
// or SubjectKeyIdentifier).
func (r *RecipientInfo) MatchesCertificate(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if len(r.SubjectKeyID) > 0 && len(cert.SubjectKeyId) > 0 {
		return bytes.Equal(r.SubjectKeyID, cert.SubjectKeyId)
	}
	if r.SerialNumber != nil && cert.SerialNumber != nil && len(r.Issuer) > 0 {
		return bytes.Equal(r.Issuer, cert.RawIssuer) && r.SerialNumber.Cmp(cert.SerialNumber) == 0
	}
	return false
}

// EnvelopedData is a parsed RFC 5652 EnvelopedData or RFC 5083 AuthEnvelopedData.
type EnvelopedData struct {
	Version        int
	Authenticated  bool // true for RFC 5083 AuthEnvelopedData (AES-GCM)
	ContentType    asn1.ObjectIdentifier
	Cipher         ContentCipher
	Recipients     []*RecipientInfo
	encryptedBytes []byte
	iv             []byte
	gcmTag         []byte
	authAttrsDER   []byte
}

// ParseContentType inspects a DER-encoded ContentInfo and returns its
// ContentType OID without decoding the inner payload.
func ParseContentType(der []byte) (asn1.ObjectIdentifier, error) {
	var ci contentInfo
	if err := unmarshal(der, &ci); err != nil {
		return nil, err
	}
	return ci.ContentType, nil
}

// --- ASN.1 structures for EnvelopedData (RFC 5652 §6) & AuthEnvelopedData (RFC 5083) ---

type envelopedDataASN1 struct {
	Version              int
	OriginatorInfo       asn1.RawValue   `asn1:"optional,tag:0"`
	RecipientInfos       []asn1.RawValue `asn1:"set"`
	EncryptedContentInfo encryptedContentInfoASN1
	UnprotectedAttrs     asn1.RawValue `asn1:"optional,tag:1"`
}

type authEnvelopedDataASN1 struct {
	Version              int
	OriginatorInfo       asn1.RawValue   `asn1:"optional,tag:0"`
	RecipientInfos       []asn1.RawValue `asn1:"set"`
	AuthEncryptedContent encryptedContentInfoASN1
	AuthAttrs            asn1.RawValue `asn1:"optional,tag:1"`
	MAC                  []byte
	UnauthAttrs          asn1.RawValue `asn1:"optional,tag:2"`
}

type encryptedContentInfoASN1 struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           []byte `asn1:"optional,tag:0"`
}

type gcmParametersASN1 struct {
	Nonce  []byte
	ICVLen int `asn1:"optional,default:12"`
}

type keyTransRecipientInfoASN1 struct {
	Version                int
	RID                    asn1.RawValue
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedKey           []byte
}

type oaepParametersASN1 struct {
	HashFunc    pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:0"`
	MaskGenFunc pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:1"`
	PSourceFunc pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:2"`
}

type keyAgreeRecipientInfoASN1 struct {
	Version                int
	Originator             asn1.RawValue // [0] EXPLICIT OriginatorIdentifierOrKey
	UKM                    []byte        `asn1:"explicit,optional,tag:1"`
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	RecipientEncryptedKeys []recipientEncryptedKeyASN1
}

type originatorPublicKeyASN1 struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type recipientEncryptedKeyASN1 struct {
	RID          asn1.RawValue
	EncryptedKey []byte
}

type recipientKeyIdentifierASN1 struct {
	SubjectKeyIdentifier []byte
	Date                 asn1.RawValue `asn1:"optional"`
	Other                asn1.RawValue `asn1:"optional"`
}

type eccCMSSharedInfoASN1 struct {
	KeyInfo     pkix.AlgorithmIdentifier
	EntityUInfo []byte `asn1:"explicit,optional,tag:0"`
	SuppPubInfo []byte `asn1:"explicit,tag:2"`
}

// Encrypt creates a DER-encoded ContentInfo holding an RFC 5652 EnvelopedData
// (for AES-CBC ciphers) or RFC 5083 AuthEnvelopedData (for AES-GCM ciphers)
// encrypted for each certificate in recipients.
//
// Supported recipient certificate public keys are RSA (encrypted with
// RSAES-OAEP SHA-256 by default, or PKCS#1 v1.5 with opts.UsePKCS1v15) and
// ECDSA / ECDH on P-256 or P-384 (RFC 5753 single-pass ECDH + AES Key Wrap).
func Encrypt(content []byte, recipients []*x509.Certificate, opts EncryptOptions) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("cms: encrypt requires at least one recipient certificate")
	}
	cipherOID, err := opts.Cipher.oid()
	if err != nil {
		return nil, err
	}
	contentType := opts.ContentType
	if contentType == nil {
		contentType = OIDData
	}

	cek := make([]byte, opts.Cipher.keyLen())
	if _, err := rand.Read(cek); err != nil {
		return nil, fmt.Errorf("cms: generate CEK: %w", err)
	}
	defer clear(cek)

	recInfos := make([]asn1.RawValue, 0, len(recipients))
	for i, cert := range recipients {
		if cert == nil {
			return nil, fmt.Errorf("cms: recipient %d is nil", i)
		}
		ri, err := buildRecipientInfo(cert, cek, opts.UsePKCS1v15)
		if err != nil {
			return nil, fmt.Errorf("cms: recipient %d (%s): %w", i, cert.Subject, err)
		}
		recInfos = append(recInfos, ri)
	}

	if opts.Cipher.isGCM() {
		return encryptAuthEnveloped(content, contentType, cipherOID, cek, recInfos)
	}
	return encryptCBCEneveloped(content, contentType, cipherOID, cek, recInfos)
}

func encryptCBCEneveloped(content []byte, contentType, cipherOID asn1.ObjectIdentifier, cek []byte, recInfos []asn1.RawValue) ([]byte, error) {
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("cms: generate IV: %w", err)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(content, aes.BlockSize)
	defer clear(padded)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	ivDER, err := asn1.Marshal(iv)
	if err != nil {
		return nil, err
	}
	env := envelopedDataASN1{
		Version:        envelopedVersion(recInfos),
		RecipientInfos: recInfos,
		EncryptedContentInfo: encryptedContentInfoASN1{
			ContentType: contentType,
			ContentEncryptionAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm:  cipherOID,
				Parameters: asn1.RawValue{FullBytes: ivDER},
			},
			EncryptedContent: ciphertext,
		},
	}
	inner, err := asn1.Marshal(env)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfo{
		ContentType: OIDEnvelopedData,
		Content:     asn1.RawValue{Class: classContext, Tag: 0, IsCompound: true, Bytes: inner},
	})
}

func encryptAuthEnveloped(content []byte, contentType, cipherOID asn1.ObjectIdentifier, cek []byte, recInfos []asn1.RawValue) ([]byte, error) {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("cms: generate GCM nonce: %w", err)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, content, nil)
	tagOffset := len(sealed) - gcm.Overhead()
	ciphertext := sealed[:tagOffset]
	mac := sealed[tagOffset:]

	paramsDER, err := asn1.Marshal(gcmParametersASN1{Nonce: nonce, ICVLen: gcm.Overhead()})
	if err != nil {
		return nil, err
	}
	env := authEnvelopedDataASN1{
		Version:        0, // RFC 5083 §2.1: MUST be 0
		RecipientInfos: recInfos,
		AuthEncryptedContent: encryptedContentInfoASN1{
			ContentType: contentType,
			ContentEncryptionAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm:  cipherOID,
				Parameters: asn1.RawValue{FullBytes: paramsDER},
			},
			EncryptedContent: ciphertext,
		},
		MAC: mac,
	}
	inner, err := asn1.Marshal(env)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfo{
		ContentType: OIDAuthEnvelopedData,
		Content:     asn1.RawValue{Class: classContext, Tag: 0, IsCompound: true, Bytes: inner},
	})
}

func envelopedVersion(recInfos []asn1.RawValue) int {
	// RFC 5652 §6.1: version is 2 if any RecipientInfo has version != 0 (e.g. KeyAgree [1] IMPLICIT, tag 0xA1).
	for _, ri := range recInfos {
		if len(ri.FullBytes) > 0 && ri.FullBytes[0] == 0xA1 {
			return 2
		}
	}
	return 0
}

func buildRecipientInfo(cert *x509.Certificate, cek []byte, usePKCS1v15 bool) (asn1.RawValue, error) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return buildRSAKeyTrans(cert, pub, cek, usePKCS1v15)
	case *ecdsa.PublicKey:
		ecdhPub, err := pub.ECDH()
		if err != nil {
			return asn1.RawValue{}, err
		}
		return buildECDHKeyAgree(cert, ecdhPub, cek)
	case *ecdh.PublicKey:
		return buildECDHKeyAgree(cert, pub, cek)
	default:
		return asn1.RawValue{}, fmt.Errorf("unsupported recipient public key type %T", cert.PublicKey)
	}
}

func buildRSAKeyTrans(cert *x509.Certificate, pub *rsa.PublicKey, cek []byte, usePKCS1v15 bool) (asn1.RawValue, error) {
	rid, err := asn1.Marshal(issuerAndSerialNumber{
		Issuer:       asn1.RawValue{FullBytes: cert.RawIssuer},
		SerialNumber: cert.SerialNumber,
	})
	if err != nil {
		return asn1.RawValue{}, err
	}

	var encKey []byte
	var alg pkix.AlgorithmIdentifier
	if usePKCS1v15 {
		encKey, err = rsa.EncryptPKCS1v15(rand.Reader, pub, cek) //nolint:staticcheck // explicit legacy CMS RSA PKCS#1 v1.5 opt-in
		if err != nil {
			return asn1.RawValue{}, err
		}
		alg = pkix.AlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue}
	} else {
		sha256OID, _ := oidOf(crypto.SHA256)
		encKey, err = rsa.EncryptOAEP(crypto.SHA256.New(), rand.Reader, pub, cek, nil)
		if err != nil {
			return asn1.RawValue{}, err
		}
		hashAlg := pkix.AlgorithmIdentifier{Algorithm: sha256OID, Parameters: asn1.NullRawValue}
		hashAlgDER, err := asn1.Marshal(hashAlg)
		if err != nil {
			return asn1.RawValue{}, err
		}
		oaepParamsDER, err := asn1.Marshal(oaepParametersASN1{
			HashFunc: hashAlg,
			MaskGenFunc: pkix.AlgorithmIdentifier{
				Algorithm:  oidMGF1,
				Parameters: asn1.RawValue{FullBytes: hashAlgDER},
			},
		})
		if err != nil {
			return asn1.RawValue{}, err
		}
		alg = pkix.AlgorithmIdentifier{
			Algorithm:  oidRSAESOAEP,
			Parameters: asn1.RawValue{FullBytes: oaepParamsDER},
		}
	}

	der, err := asn1.Marshal(keyTransRecipientInfoASN1{
		Version:                0,
		RID:                    asn1.RawValue{FullBytes: rid},
		KeyEncryptionAlgorithm: alg,
		EncryptedKey:           encKey,
	})
	if err != nil {
		return asn1.RawValue{}, err
	}
	return asn1.RawValue{FullBytes: der}, nil
}

func buildECDHKeyAgree(cert *x509.Certificate, recipPub *ecdh.PublicKey, cek []byte) (asn1.RawValue, error) {
	var kdfOID, wrapOID asn1.ObjectIdentifier
	var kdfHash crypto.Hash
	var kekLen int

	switch recipPub.Curve() {
	case ecdh.P256():
		kdfOID = oidECDHStdSHA256KDF
		kdfHash = crypto.SHA256
		if len(cek) <= 16 {
			wrapOID = oidAES128Wrap
			kekLen = 16
		} else {
			wrapOID = oidAES256Wrap
			kekLen = 32
		}
	case ecdh.P384():
		kdfOID = oidECDHStdSHA384KDF
		kdfHash = crypto.SHA384
		wrapOID = oidAES256Wrap
		kekLen = 32
	default:
		return asn1.RawValue{}, fmt.Errorf("unsupported ECDH curve %v (want P-256 or P-384)", recipPub.Curve())
	}

	ephem, err := recipPub.Curve().GenerateKey(rand.Reader)
	if err != nil {
		return asn1.RawValue{}, fmt.Errorf("generate ephemeral ECDH key: %w", err)
	}
	shared, err := ephem.ECDH(recipPub)
	if err != nil {
		return asn1.RawValue{}, fmt.Errorf("ECDH agreement: %w", err)
	}
	defer clear(shared)

	sharedInfo, err := marshalECCSharedInfo(wrapOID, nil, kekLen*8)
	if err != nil {
		return asn1.RawValue{}, err
	}
	kek, err := x963KDF(kdfHash, shared, sharedInfo, kekLen)
	if err != nil {
		return asn1.RawValue{}, err
	}
	defer clear(kek)

	wrappedCEK, err := aesKeyWrap(kek, cek)
	if err != nil {
		return asn1.RawValue{}, err
	}

	// RFC 5753 §4: id-ecPublicKey parameters SHOULD be absent in OriginatorPublicKey.
	origPubDER, err := asn1.Marshal(originatorPublicKeyASN1{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: oidECPublicKey,
		},
		PublicKey: asn1.BitString{
			Bytes:     ephem.PublicKey().Bytes(),
			BitLength: len(ephem.PublicKey().Bytes()) * 8,
		},
	})
	if err != nil {
		return asn1.RawValue{}, err
	}
	// originator [0] EXPLICIT OriginatorIdentifierOrKey where originatorKey is [1] IMPLICIT OriginatorPublicKey.
	var origPubSeq asn1.RawValue
	if _, err := asn1.Unmarshal(origPubDER, &origPubSeq); err != nil {
		return asn1.RawValue{}, err
	}
	origKeyTagged, err := asn1.Marshal(asn1.RawValue{
		Class:      classContext,
		Tag:        1,
		IsCompound: true,
		Bytes:      origPubSeq.Bytes,
	})
	if err != nil {
		return asn1.RawValue{}, err
	}

	wrapAlgDER, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: wrapOID})
	if err != nil {
		return asn1.RawValue{}, err
	}
	ridDER, err := asn1.Marshal(issuerAndSerialNumber{
		Issuer:       asn1.RawValue{FullBytes: cert.RawIssuer},
		SerialNumber: cert.SerialNumber,
	})
	if err != nil {
		return asn1.RawValue{}, err
	}

	kari := keyAgreeRecipientInfoASN1{
		Version: 3,
		Originator: asn1.RawValue{
			Class:      classContext,
			Tag:        0,
			IsCompound: true,
			Bytes:      origKeyTagged,
		},
		KeyEncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  kdfOID,
			Parameters: asn1.RawValue{FullBytes: wrapAlgDER},
		},
		RecipientEncryptedKeys: []recipientEncryptedKeyASN1{{
			RID:          asn1.RawValue{FullBytes: ridDER},
			EncryptedKey: wrappedCEK,
		}},
	}
	kariDER, err := asn1.Marshal(kari)
	if err != nil {
		return asn1.RawValue{}, err
	}
	var kariSeq asn1.RawValue
	if _, err := asn1.Unmarshal(kariDER, &kariSeq); err != nil {
		return asn1.RawValue{}, err
	}
	// RecipientInfo CHOICE: kari [1] IMPLICIT KeyAgreeRecipientInfo.
	taggedKari, err := asn1.Marshal(asn1.RawValue{
		Class:      classContext,
		Tag:        1,
		IsCompound: true,
		Bytes:      kariSeq.Bytes,
	})
	if err != nil {
		return asn1.RawValue{}, err
	}
	return asn1.RawValue{FullBytes: taggedKari}, nil
}

func marshalECCSharedInfo(wrapOID asn1.ObjectIdentifier, ukm []byte, keyBits int) ([]byte, error) {
	if keyBits < 0 || keyBits > 0x7fffffff {
		return nil, fmt.Errorf("cms: invalid ECC shared info keyBits %d", keyBits)
	}
	var suppPub [4]byte
	binary.BigEndian.PutUint32(suppPub[:], uint32(keyBits))
	return asn1.Marshal(eccCMSSharedInfoASN1{
		KeyInfo:     pkix.AlgorithmIdentifier{Algorithm: wrapOID},
		EntityUInfo: ukm,
		SuppPubInfo: suppPub[:],
	})
}

// ParseEnveloped parses a DER-encoded ContentInfo holding an RFC 5652
// EnvelopedData or RFC 5083 AuthEnvelopedData.
func ParseEnveloped(der []byte) (*EnvelopedData, error) {
	var ci contentInfo
	if err := unmarshal(der, &ci); err != nil {
		return nil, err
	}
	switch {
	case ci.ContentType.Equal(OIDEnvelopedData):
		return parseEnvelopedData(ci.Content.Bytes)
	case ci.ContentType.Equal(OIDAuthEnvelopedData):
		return parseAuthEnvelopedData(ci.Content.Bytes)
	default:
		return nil, fmt.Errorf("%w: content type %v is not EnvelopedData or AuthEnvelopedData", ErrMalformed, ci.ContentType)
	}
}

func parseEnvelopedData(raw []byte) (*EnvelopedData, error) {
	var env envelopedDataASN1
	if err := unmarshal(raw, &env); err != nil {
		return nil, err
	}
	ciph, ok := cipherFromOID(env.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm)
	if !ok || ciph.isGCM() {
		return nil, fmt.Errorf("%w: unsupported EnvelopedData cipher %v", ErrMalformed, env.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm)
	}
	var iv []byte
	if err := unmarshal(env.EncryptedContentInfo.ContentEncryptionAlgorithm.Parameters.FullBytes, &iv); err != nil {
		return nil, fmt.Errorf("%w: AES-CBC IV: %w", ErrMalformed, err)
	}
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("%w: AES-CBC IV is %d bytes, want %d", ErrMalformed, len(iv), aes.BlockSize)
	}
	recipients, err := parseRecipientInfos(env.RecipientInfos)
	if err != nil {
		return nil, err
	}
	return &EnvelopedData{
		Version:        env.Version,
		Authenticated:  false,
		ContentType:    env.EncryptedContentInfo.ContentType,
		Cipher:         ciph,
		Recipients:     recipients,
		encryptedBytes: env.EncryptedContentInfo.EncryptedContent,
		iv:             iv,
	}, nil
}

func parseAuthEnvelopedData(raw []byte) (*EnvelopedData, error) {
	var env authEnvelopedDataASN1
	if err := unmarshal(raw, &env); err != nil {
		return nil, err
	}
	ciph, ok := cipherFromOID(env.AuthEncryptedContent.ContentEncryptionAlgorithm.Algorithm)
	if !ok || !ciph.isGCM() {
		return nil, fmt.Errorf("%w: unsupported AuthEnvelopedData cipher %v", ErrMalformed, env.AuthEncryptedContent.ContentEncryptionAlgorithm.Algorithm)
	}
	var params gcmParametersASN1
	if err := unmarshal(env.AuthEncryptedContent.ContentEncryptionAlgorithm.Parameters.FullBytes, &params); err != nil {
		return nil, fmt.Errorf("%w: AES-GCM parameters: %w", ErrMalformed, err)
	}
	if len(params.Nonce) != 12 {
		return nil, fmt.Errorf("%w: AES-GCM nonce is %d bytes, want 12", ErrMalformed, len(params.Nonce))
	}
	if len(env.MAC) != params.ICVLen || len(env.MAC) < 12 || len(env.MAC) > 16 {
		return nil, fmt.Errorf("%w: AES-GCM MAC length %d (ICVLen=%d)", ErrMalformed, len(env.MAC), params.ICVLen)
	}
	recipients, err := parseRecipientInfos(env.RecipientInfos)
	if err != nil {
		return nil, err
	}
	var aad []byte
	if len(env.AuthAttrs.Bytes) > 0 {
		// RFC 5083 §2.3: AAD is DER SET OF Attribute (replace [1] tag with 0x31).
		aad = make([]byte, len(env.AuthAttrs.FullBytes))
		copy(aad, env.AuthAttrs.FullBytes)
		aad[0] = tagSet
	}
	return &EnvelopedData{
		Version:        env.Version,
		Authenticated:  true,
		ContentType:    env.AuthEncryptedContent.ContentType,
		Cipher:         ciph,
		Recipients:     recipients,
		encryptedBytes: env.AuthEncryptedContent.EncryptedContent,
		iv:             params.Nonce,
		gcmTag:         env.MAC,
		authAttrsDER:   aad,
	}, nil
}

func parseRecipientInfos(raws []asn1.RawValue) ([]*RecipientInfo, error) {
	var out []*RecipientInfo
	for _, raw := range raws {
		switch {
		case raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagSequence:
			ri, err := parseKeyTransRecipientInfo(raw.FullBytes)
			if err != nil {
				return nil, err
			}
			out = append(out, ri)
		case raw.Class == classContext && raw.Tag == 1:
			ris, err := parseKeyAgreeRecipientInfo(raw.Bytes)
			if err != nil {
				return nil, err
			}
			out = append(out, ris...)
		default:
			// Ignore other RecipientInfo variants (KEK, Password, Other) gracefully.
		}
	}
	return out, nil
}

func parseKeyTransRecipientInfo(fullBytes []byte) (*RecipientInfo, error) {
	var ktri keyTransRecipientInfoASN1
	if err := unmarshal(fullBytes, &ktri); err != nil {
		return nil, err
	}
	ri := &RecipientInfo{
		Type:                   RecipientKeyTrans,
		KeyEncryptionAlgorithm: ktri.KeyEncryptionAlgorithm,
		encryptedKey:           ktri.EncryptedKey,
	}
	if ktri.RID.Class == classContext && ktri.RID.Tag == tagSubjectKeyID {
		ri.SubjectKeyID = ktri.RID.Bytes
	} else {
		var ias issuerAndSerialNumber
		if err := unmarshal(ktri.RID.FullBytes, &ias); err != nil {
			return nil, fmt.Errorf("%w: KeyTrans RID: %w", ErrMalformed, err)
		}
		ri.Issuer = ias.Issuer.FullBytes
		ri.SerialNumber = ias.SerialNumber
	}
	return ri, nil
}

func parseKeyAgreeRecipientInfo(innerBytes []byte) ([]*RecipientInfo, error) {
	// Re-wrap IMPLICIT [1] bytes as a SEQUENCE for asn1.Unmarshal.
	seqBytes, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      innerBytes,
	})
	if err != nil {
		return nil, err
	}
	var kari keyAgreeRecipientInfoASN1
	if err := unmarshal(seqBytes, &kari); err != nil {
		return nil, fmt.Errorf("%w: KeyAgreeRecipientInfo: %w", ErrMalformed, err)
	}

	kdfHash, err := ecdhKDFHash(kari.KeyEncryptionAlgorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	var wrapAlg pkix.AlgorithmIdentifier
	if err := unmarshal(kari.KeyEncryptionAlgorithm.Parameters.FullBytes, &wrapAlg); err != nil {
		return nil, fmt.Errorf("%w: KeyAgree wrap algorithm: %w", ErrMalformed, err)
	}

	origPub, err := parseOriginatorECDHKey(kari.Originator)
	if err != nil {
		return nil, err
	}

	var out []*RecipientInfo
	for _, rek := range kari.RecipientEncryptedKeys {
		ri := &RecipientInfo{
			Type:                   RecipientKeyAgree,
			KeyEncryptionAlgorithm: kari.KeyEncryptionAlgorithm,
			encryptedKey:           rek.EncryptedKey,
			originatorPub:          origPub,
			ukm:                    kari.UKM,
			keyWrapOID:             wrapAlg.Algorithm,
			kdfHash:                kdfHash,
		}
		if rek.RID.Class == classContext && rek.RID.Tag == 0 {
			// rKeyId [0] IMPLICIT RecipientKeyIdentifier
			rkiSeq, err := asn1.Marshal(asn1.RawValue{
				Class:      asn1.ClassUniversal,
				Tag:        asn1.TagSequence,
				IsCompound: true,
				Bytes:      rek.RID.Bytes,
			})
			if err != nil {
				return nil, err
			}
			var rki recipientKeyIdentifierASN1
			if err := unmarshal(rkiSeq, &rki); err != nil {
				return nil, fmt.Errorf("%w: RecipientKeyIdentifier: %w", ErrMalformed, err)
			}
			ri.SubjectKeyID = rki.SubjectKeyIdentifier
		} else {
			var ias issuerAndSerialNumber
			if err := unmarshal(rek.RID.FullBytes, &ias); err != nil {
				return nil, fmt.Errorf("%w: KeyAgree RID: %w", ErrMalformed, err)
			}
			ri.Issuer = ias.Issuer.FullBytes
			ri.SerialNumber = ias.SerialNumber
		}
		out = append(out, ri)
	}
	return out, nil
}

func parseOriginatorECDHKey(orig asn1.RawValue) (*ecdh.PublicKey, error) {
	if orig.Class != classContext || orig.Tag != 0 || !orig.IsCompound {
		return nil, fmt.Errorf("%w: KeyAgree originator must be [0] EXPLICIT", ErrMalformed)
	}
	// orig.Bytes holds the inner CHOICE: originatorKey [1] IMPLICIT OriginatorPublicKey.
	var choice asn1.RawValue
	if err := unmarshal(orig.Bytes, &choice); err != nil {
		return nil, fmt.Errorf("%w: KeyAgree originator: %w", ErrMalformed, err)
	}
	if choice.Class != classContext || choice.Tag != 1 {
		return nil, fmt.Errorf("%w: unsupported KeyAgree originator choice tag %d", ErrMalformed, choice.Tag)
	}
	seq, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      choice.Bytes,
	})
	if err != nil {
		return nil, err
	}
	var opk originatorPublicKeyASN1
	if err := unmarshal(seq, &opk); err != nil {
		return nil, fmt.Errorf("%w: OriginatorPublicKey: %w", ErrMalformed, err)
	}
	if !opk.Algorithm.Algorithm.Equal(oidECPublicKey) {
		return nil, fmt.Errorf("%w: unsupported originator key algorithm %v", ErrMalformed, opk.Algorithm.Algorithm)
	}
	var curve ecdh.Curve
	hasCurveParam := len(opk.Algorithm.Parameters.FullBytes) > 0 &&
		(opk.Algorithm.Parameters.Class != asn1.ClassUniversal || opk.Algorithm.Parameters.Tag != asn1.TagNull)
	if hasCurveParam {
		var curveOID asn1.ObjectIdentifier
		if err := unmarshal(opk.Algorithm.Parameters.FullBytes, &curveOID); err != nil {
			return nil, fmt.Errorf("%w: originator curve OID: %w", ErrMalformed, err)
		}
		switch {
		case curveOID.Equal(oidCurveP256):
			curve = ecdh.P256()
		case curveOID.Equal(oidCurveP384):
			curve = ecdh.P384()
		default:
			return nil, fmt.Errorf("%w: unsupported originator curve %v", ErrMalformed, curveOID)
		}
	} else {
		// Infer curve from uncompressed point size when parameters are absent or NULL (RFC 5753 §4).
		switch len(opk.PublicKey.Bytes) {
		case 1 + 2*((elliptic.P256().Params().BitSize+7)/8):
			curve = ecdh.P256()
		case 1 + 2*((elliptic.P384().Params().BitSize+7)/8):
			curve = ecdh.P384()
		default:
			return nil, fmt.Errorf("%w: cannot infer originator EC curve from %d-byte point", ErrMalformed, len(opk.PublicKey.Bytes))
		}
	}
	pub, err := curve.NewPublicKey(opk.PublicKey.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid originator EC point: %w", ErrMalformed, err)
	}
	return pub, nil
}

func ecdhKDFHash(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case oid.Equal(oidECDHStdSHA256KDF):
		return crypto.SHA256, nil
	case oid.Equal(oidECDHStdSHA384KDF):
		return crypto.SHA384, nil
	case oid.Equal(oidECDHStdSHA512KDF):
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("%w: unsupported ECDH KDF algorithm %v", ErrMalformed, oid)
	}
}

func wrapKeyLen(oid asn1.ObjectIdentifier) (int, error) {
	switch {
	case oid.Equal(oidAES128Wrap):
		return 16, nil
	case oid.Equal(oidAES192Wrap):
		return 24, nil
	case oid.Equal(oidAES256Wrap):
		return 32, nil
	default:
		return 0, fmt.Errorf("%w: unsupported AES key wrap OID %v", ErrMalformed, oid)
	}
}

// Decrypt decrypts e for the recipient identified by cert using key.
//
// For RSA recipients, key must implement [crypto.Decrypter] (e.g., *rsa.PrivateKey
// or *piv.Key.Decrypter). For ECDH recipients, key must implement [KeyAgreement]
// (e.g., *ecdh.PrivateKey or a PIV adapter) or be an *ecdsa.PrivateKey.
func (e *EnvelopedData) Decrypt(cert *x509.Certificate, key any) ([]byte, error) {
	if cert == nil || key == nil {
		return nil, fmt.Errorf("%w: certificate and key are required", ErrDecrypt)
	}
	var matched *RecipientInfo
	for _, r := range e.Recipients {
		if r.MatchesCertificate(cert) {
			matched = r
			break
		}
	}
	if matched == nil {
		return nil, fmt.Errorf("%w: no RecipientInfo matches certificate %s", ErrDecrypt, cert.Subject)
	}
	return e.DecryptRecipient(matched, key)
}

// DecryptRecipient decrypts e using a specific matched RecipientInfo and key.
func (e *EnvelopedData) DecryptRecipient(r *RecipientInfo, key any) ([]byte, error) {
	if r == nil || key == nil {
		return nil, fmt.Errorf("%w: recipient and key are required", ErrDecrypt)
	}
	var cek []byte
	var err error
	switch r.Type {
	case RecipientKeyTrans:
		cek, err = decryptKeyTrans(r, key)
	case RecipientKeyAgree:
		cek, err = decryptKeyAgree(r, key)
	default:
		return nil, fmt.Errorf("%w: unsupported recipient type %v", ErrDecrypt, r.Type)
	}
	if err != nil {
		return nil, err
	}
	defer clear(cek)

	if len(cek) != e.Cipher.keyLen() {
		return nil, fmt.Errorf("%w: unwrapped CEK length %d, want %d", ErrDecrypt, len(cek), e.Cipher.keyLen())
	}
	if e.Authenticated {
		return decryptGCMContent(cek, e.iv, e.encryptedBytes, e.gcmTag, e.authAttrsDER)
	}
	return decryptCBCContent(cek, e.iv, e.encryptedBytes)
}

func decryptKeyTrans(r *RecipientInfo, key any) ([]byte, error) {
	dec, ok := key.(crypto.Decrypter)
	if !ok {
		return nil, fmt.Errorf("%w: RSA recipient requires crypto.Decrypter, got %T", ErrDecrypt, key)
	}
	switch {
	case r.KeyEncryptionAlgorithm.Algorithm.Equal(oidRSAEncryption):
		cek, err := dec.Decrypt(rand.Reader, r.encryptedKey, nil)
		if err != nil {
			return nil, fmt.Errorf("%w: RSA PKCS#1 v1.5 decrypt: %w", ErrDecrypt, err)
		}
		return cek, nil
	case r.KeyEncryptionAlgorithm.Algorithm.Equal(oidRSAESOAEP):
		opts, err := parseOAEPOptions(r.KeyEncryptionAlgorithm.Parameters.FullBytes)
		if err != nil {
			return nil, err
		}
		cek, err := dec.Decrypt(rand.Reader, r.encryptedKey, opts)
		if err != nil {
			return nil, fmt.Errorf("%w: RSA-OAEP decrypt: %w", ErrDecrypt, err)
		}
		return cek, nil
	default:
		return nil, fmt.Errorf("%w: unsupported KeyTrans algorithm %v", ErrDecrypt, r.KeyEncryptionAlgorithm.Algorithm)
	}
}

func parseOAEPOptions(paramBytes []byte) (*rsa.OAEPOptions, error) {
	// Per RFC 4055 §4.1, empty parameters default to SHA-1 which this package refuses.
	if len(paramBytes) == 0 {
		return nil, fmt.Errorf("%w: RSA-OAEP SHA-1 default is not supported", ErrDecrypt)
	}
	var params oaepParametersASN1
	if err := unmarshal(paramBytes, &params); err != nil {
		return nil, fmt.Errorf("%w: RSA-OAEP parameters: %w", ErrMalformed, err)
	}
	h, ok := hashOf(params.HashFunc.Algorithm)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported RSA-OAEP hash %v", ErrDecrypt, params.HashFunc.Algorithm)
	}
	mgfHash := h
	if len(params.MaskGenFunc.Algorithm) > 0 {
		if !params.MaskGenFunc.Algorithm.Equal(oidMGF1) {
			return nil, fmt.Errorf("%w: unsupported RSA-OAEP MGF %v", ErrDecrypt, params.MaskGenFunc.Algorithm)
		}
		var mgfInner pkix.AlgorithmIdentifier
		if err := unmarshal(params.MaskGenFunc.Parameters.FullBytes, &mgfInner); err != nil {
			return nil, fmt.Errorf("%w: RSA-OAEP MGF1 parameters: %w", ErrMalformed, err)
		}
		var ok bool
		if mgfHash, ok = hashOf(mgfInner.Algorithm); !ok {
			return nil, fmt.Errorf("%w: unsupported RSA-OAEP MGF1 hash %v", ErrDecrypt, mgfInner.Algorithm)
		}
	}
	var label []byte
	if len(params.PSourceFunc.Algorithm) > 0 {
		if !params.PSourceFunc.Algorithm.Equal(oidPSpecified) {
			return nil, fmt.Errorf("%w: unsupported RSA-OAEP pSource %v", ErrDecrypt, params.PSourceFunc.Algorithm)
		}
		if err := unmarshal(params.PSourceFunc.Parameters.FullBytes, &label); err != nil {
			return nil, fmt.Errorf("%w: RSA-OAEP label: %w", ErrMalformed, err)
		}
	}
	return &rsa.OAEPOptions{Hash: h, MGFHash: mgfHash, Label: label}, nil
}

func decryptKeyAgree(r *RecipientInfo, key any) ([]byte, error) {
	var ka KeyAgreement
	switch k := key.(type) {
	case KeyAgreement:
		ka = k
	case *ecdsa.PrivateKey:
		var err error
		ka, err = k.ECDH()
		if err != nil {
			return nil, fmt.Errorf("%w: convert ECDSA key to ECDH: %w", ErrDecrypt, err)
		}
	default:
		return nil, fmt.Errorf("%w: ECDH recipient requires KeyAgreement or *ecdsa.PrivateKey, got %T", ErrDecrypt, key)
	}

	kekLen, err := wrapKeyLen(r.keyWrapOID)
	if err != nil {
		return nil, err
	}
	shared, err := ka.ECDH(r.originatorPub)
	if err != nil {
		return nil, fmt.Errorf("%w: ECDH key agreement: %w", ErrDecrypt, err)
	}
	defer clear(shared)

	sharedInfo, err := marshalECCSharedInfo(r.keyWrapOID, r.ukm, kekLen*8)
	if err != nil {
		return nil, err
	}
	kek, err := x963KDF(r.kdfHash, shared, sharedInfo, kekLen)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	return aesKeyUnwrap(kek, r.encryptedKey)
}

func decryptCBCContent(cek, iv, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("%w: invalid AES-CBC ciphertext length %d", ErrDecrypt, len(ciphertext))
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ciphertext))
	defer clear(plain)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
	return pkcs7Unpad(plain, aes.BlockSize)
}

func decryptGCMContent(cek, nonce, ciphertext, tag, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCMWithTagSize(block, len(tag))
	if err != nil {
		return nil, err
	}
	combined := make([]byte, len(ciphertext)+len(tag))
	copy(combined, ciphertext)
	copy(combined[len(ciphertext):], tag)
	plain, err := gcm.Open(nil, nonce, combined, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: AES-GCM authentication failed: %w", ErrDecrypt, err)
	}
	return plain, nil
}
