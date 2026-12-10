package web

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// sealer encrypts and authenticates cookie values with AES-256-GCM. Each
// purpose (session, login) uses its own derived key, and the cookie name is
// bound as additional data so a value can't be moved between cookies.
type sealer struct {
	aeads []cipher.AEAD
}

const minKeyBytes = 32

func newSealer(keyFile []byte, purpose string) (*sealer, error) {
	var s sealer
	for line := range bytes.Lines(keyFile) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if len(line) < minKeyBytes {
			return nil, fmt.Errorf("session key %d is shorter than %d bytes", len(s.aeads)+1, minKeyBytes)
		}
		key, err := hkdf.Key(sha256.New, line, nil, "jita-web "+purpose, 32)
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		s.aeads = append(s.aeads, aead)
	}
	if len(s.aeads) == 0 {
		return nil, errors.New("no session keys found")
	}
	return &s, nil
}

func (s *sealer) seal(name string, plaintext []byte) string {
	aead := s.aeads[0]
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plaintext)+aead.Overhead())
	_, _ = rand.Read(nonce)
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, plaintext, []byte(name)))
}

func (s *sealer) open(name, value string) ([]byte, error) {
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, errors.New("malformed cookie")
	}
	for _, aead := range s.aeads {
		if len(data) < aead.NonceSize()+aead.Overhead() {
			return nil, errors.New("malformed cookie")
		}
		pt, err := aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], []byte(name))
		if err == nil {
			return pt, nil
		}
	}
	return nil, errors.New("cookie failed authentication")
}
