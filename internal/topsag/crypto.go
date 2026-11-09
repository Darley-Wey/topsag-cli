package topsag

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"unicode/utf8"
)

// These are vendor protocol constants, shared by the original official client.
const protocolKey = "6a3c2dd76f53e69b"
const fallbackPassword = "frp8fhf8nfr@fmy.GQH"

func Encrypt(text string) string {
	b := []byte(text)
	if n := len(b) % aes.BlockSize; n != 0 {
		b = append(b, make([]byte, aes.BlockSize-n)...)
	}
	block, _ := aes.NewCipher([]byte(protocolKey))
	out := make([]byte, len(b))
	cipher.NewCBCEncrypter(block, []byte(protocolKey)).CryptBlocks(out, b)
	inner := base64.StdEncoding.EncodeToString(out)
	return base64.StdEncoding.EncodeToString([]byte(inner))
}

func Decrypt(encoded string) ([]byte, error) {
	bad := errors.New("invalid encrypted TopSAG payload")
	inner, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, bad
	}
	b, err := base64.StdEncoding.DecodeString(string(inner))
	if err != nil || len(b)%aes.BlockSize != 0 {
		return nil, bad
	}
	block, _ := aes.NewCipher([]byte(protocolKey))
	out := make([]byte, len(b))
	cipher.NewCBCDecrypter(block, []byte(protocolKey)).CryptBlocks(out, b)
	out = bytes.TrimRight(out, "\x00")
	if !utf8.Valid(out) {
		return nil, bad
	}
	return out, nil
}

func encryptJSON(value any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return "", err
	}
	return Encrypt(string(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))), nil
}
