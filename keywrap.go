package cms

import (
	"crypto"
	"crypto/aes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

var defaultAESWrapIV = [8]byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}

// aesKeyWrap implements RFC 3394 §2.2.1 AES Key Wrap.
func aesKeyWrap(kek, plaintext []byte) ([]byte, error) {
	if len(plaintext) < 16 || len(plaintext)%8 != 0 {
		return nil, fmt.Errorf("cms: AES key wrap plaintext length %d must be a multiple of 8 >= 16", len(plaintext))
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("cms: AES key wrap cipher: %w", err)
	}
	n := len(plaintext) / 8
	a := defaultAESWrapIV
	r := make([][8]byte, n)
	for i := range n {
		copy(r[i][:], plaintext[i*8:(i+1)*8])
	}
	var buf [16]byte
	defer clear(buf[:])
	for j := range 6 {
		for i := range n {
			copy(buf[:8], a[:])
			copy(buf[8:], r[i][:])
			block.Encrypt(buf[:], buf[:])
			t := uint64(n*j + i + 1)
			var tBytes [8]byte
			binary.BigEndian.PutUint64(tBytes[:], t)
			for k := range 8 {
				a[k] = buf[k] ^ tBytes[k]
			}
			copy(r[i][:], buf[8:])
		}
	}
	out := make([]byte, 8+len(plaintext))
	copy(out[:8], a[:])
	for i := range n {
		copy(out[(i+1)*8:(i+2)*8], r[i][:])
	}
	return out, nil
}

// aesKeyUnwrap implements RFC 3394 §2.2.2 AES Key Unwrap with constant-time IV check.
func aesKeyUnwrap(kek, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 24 || len(ciphertext)%8 != 0 {
		return nil, fmt.Errorf("%w: invalid AES key wrap ciphertext length %d", ErrDecrypt, len(ciphertext))
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("cms: AES key unwrap cipher: %w", err)
	}
	n := len(ciphertext)/8 - 1
	var a [8]byte
	copy(a[:], ciphertext[:8])
	r := make([][8]byte, n)
	for i := range n {
		copy(r[i][:], ciphertext[(i+1)*8:(i+2)*8])
	}
	defer func() {
		clear(a[:])
		for i := range r {
			clear(r[i][:])
		}
	}()
	var buf [16]byte
	defer clear(buf[:])
	for j := 5; j >= 0; j-- {
		for i := n - 1; i >= 0; i-- {
			t := uint64(n*j + i + 1) //nolint:gosec // n >= 1, j >= 0, i >= 0
			var tBytes [8]byte
			binary.BigEndian.PutUint64(tBytes[:], t)
			for k := range 8 {
				buf[k] = a[k] ^ tBytes[k]
			}
			copy(buf[8:], r[i][:])
			block.Decrypt(buf[:], buf[:])
			copy(a[:], buf[:8])
			copy(r[i][:], buf[8:])
		}
	}
	if subtle.ConstantTimeCompare(a[:], defaultAESWrapIV[:]) != 1 {
		return nil, fmt.Errorf("%w: AES key unwrap integrity check failed", ErrDecrypt)
	}
	out := make([]byte, n*8)
	for i := range n {
		copy(out[i*8:(i+1)*8], r[i][:])
	}
	return out, nil
}

// x963KDF implements ANSI X9.63 Key Derivation Function (RFC 5753 §7.2).
func x963KDF(h crypto.Hash, sharedSecret, sharedInfo []byte, keyLen int) ([]byte, error) {
	if keyLen <= 0 {
		return nil, errors.New("cms: X9.63 KDF key length must be positive")
	}
	hashSize := h.Size()
	reps := (keyLen + hashSize - 1) / hashSize
	out := make([]byte, 0, reps*hashSize)
	var counter [4]byte
	for i := 1; i <= reps; i++ {
		binary.BigEndian.PutUint32(counter[:], uint32(i)) //nolint:gosec // i >= 1 and bounded by reps
		hh := h.New()
		hh.Write(sharedSecret)
		hh.Write(counter[:])
		hh.Write(sharedInfo)
		out = hh.Sum(out)
	}
	res := make([]byte, keyLen)
	copy(res, out[:keyLen])
	clear(out)
	return res, nil
}

// pkcs7Pad appends RFC 5652 §6.3 PKCS#7 padding for blockSize.
func pkcs7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad) //nolint:gosec // pad is in 1..blockSize (<= 16)
	}
	return out
}

// pkcs7Unpad validates and strips PKCS#7 padding in constant time.
func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, fmt.Errorf("%w: invalid padded length", ErrDecrypt)
	}
	padByte := data[len(data)-1]
	padLen := int(padByte)
	good := subtle.ConstantTimeLessOrEq(1, padLen) & subtle.ConstantTimeLessOrEq(padLen, blockSize)
	checkStart := len(data) - blockSize
	for i := checkStart; i < len(data); i++ {
		inPad := subtle.ConstantTimeLessOrEq(len(data)-padLen, i)
		eq := subtle.ConstantTimeByteEq(data[i], padByte)
		// If inPad == 1, require eq == 1.
		good &= (1 - inPad) | eq
	}
	if good != 1 {
		return nil, fmt.Errorf("%w: invalid PKCS#7 padding", ErrDecrypt)
	}
	out := make([]byte, len(data)-padLen)
	copy(out, data[:len(data)-padLen])
	return out, nil
}
