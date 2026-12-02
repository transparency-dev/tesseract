// Copyright 2026 Google LLC. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package signer provides PEM-backed crypto.Signer implementations for
// TesseraCT logs (ECDSA with SHA-256 and pure ML-DSA-44).
package signer

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
)

// ECDSAWithSHA256Signer implements crypto.Signer for ECDSA keys using SHA-256.
type ECDSAWithSHA256Signer struct {
	publicKey  *ecdsa.PublicKey
	privateKey *ecdsa.PrivateKey
}

// Public returns the ECDSA public key.
func (s *ECDSAWithSHA256Signer) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs digest with the ECDSA private key. Only crypto.SHA256 is supported.
func (s *ECDSAWithSHA256Signer) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil {
		return nil, errors.New("opts cannot be nil")
	}
	if opts.HashFunc() != crypto.SHA256 {
		return nil, fmt.Errorf("unsupported hash func: %v", opts.HashFunc())
	}
	if len(digest) != opts.HashFunc().Size() {
		return nil, fmt.Errorf("digest bytes length %d does not match hash function bytes length %d", len(digest), opts.HashFunc().Size())
	}

	return ecdsa.SignASN1(rand, s.privateKey, digest)
}

// MLDSA44Signer implements crypto.Signer for pure ML-DSA-44 keys.
type MLDSA44Signer struct {
	publicKey  *mldsa.PublicKey
	privateKey *mldsa.PrivateKey
}

// Public returns the ML-DSA-44 public key.
func (s *MLDSA44Signer) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs message directly with the ML-DSA-44 private key.
// Pre-hashing is not supported (opts must be nil or have HashFunc() == crypto.Hash(0)).
func (s *MLDSA44Signer) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.Hash(0) {
		return nil, fmt.Errorf("unsupported hash func for ML-DSA-44: %v", opts.HashFunc())
	}
	return s.privateKey.Sign(rand, message, nil)
}

// NewFromPEM parses PEM-encoded public and private keys, verifies that they
// form a matching ECDSA or ML-DSA-44 key pair, and returns a crypto.Signer.
func NewFromPEM(pubPEM, privPEM []byte) (crypto.Signer, error) {
	pubBlock, err := decodeSinglePEM(pubPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key PEM: %w", err)
	}
	if pubBlock.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("unsupported public key PEM type: %s", pubBlock.Type)
	}
	pubKey, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	s, err := NewFromPrivateKeyPEM(privPEM)
	if err != nil {
		return nil, err
	}

	switch priv := s.(type) {
	case *ECDSAWithSHA256Signer:
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("key type mismatch: public key is %T, private key is ECDSA", pubKey)
		}
		if !priv.privateKey.PublicKey.Equal(ecPub) {
			return nil, errors.New("signer key pair doesn't match")
		}
		priv.publicKey = ecPub
		return priv, nil
	case *MLDSA44Signer:
		mlPub, ok := pubKey.(*mldsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("key type mismatch: public key is %T, private key is ML-DSA-44", pubKey)
		}
		if mlPub.Parameters() != mldsa.MLDSA44() {
			return nil, fmt.Errorf("unsupported ML-DSA public key parameter set: %v", mlPub.Parameters())
		}
		if !priv.privateKey.PublicKey().Equal(mlPub) {
			return nil, errors.New("signer key pair doesn't match")
		}
		priv.publicKey = mlPub
		return priv, nil
	default:
		return nil, fmt.Errorf("unsupported signer type: %T", s)
	}
}

// NewFromPrivateKeyPEM parses a PEM-encoded ECDSA or ML-DSA-44 private key
// and returns a crypto.Signer.
func NewFromPrivateKeyPEM(privPEM []byte) (crypto.Signer, error) {
	privBlock, err := decodeSinglePEM(privPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to decode private key PEM: %w", err)
	}

	var parsed any
	switch privBlock.Type {
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(privBlock.Bytes)
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(privBlock.Bytes)
	default:
		return nil, fmt.Errorf("unsupported private key PEM type: %s", privBlock.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	switch k := parsed.(type) {
	case *ecdsa.PrivateKey:
		return &ECDSAWithSHA256Signer{
			publicKey:  &k.PublicKey,
			privateKey: k,
		}, nil
	case *mldsa.PrivateKey:
		if k.PublicKey().Parameters() != mldsa.MLDSA44() {
			return nil, fmt.Errorf("unsupported ML-DSA parameter set: %v", k.PublicKey().Parameters())
		}
		return &MLDSA44Signer{
			publicKey:  k.PublicKey(),
			privateKey: k,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported private key type: %T", parsed)
	}
}

func decodeSinglePEM(data []byte) (*pem.Block, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, errors.New("failed to decode PEM")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("extra data after decoding PEM: %v", rest)
	}
	return block, nil
}
