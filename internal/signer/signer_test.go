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

package signer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func mustECDSAPEMs(t *testing.T, pkcs8 bool) (pubPEM, privPEM []byte) {
	t.Helper()
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&sk.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	if pkcs8 {
		privDER, err := x509.MarshalPKCS8PrivateKey(sk)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
		}
		privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	} else {
		privDER, err := x509.MarshalECPrivateKey(sk)
		if err != nil {
			t.Fatalf("MarshalECPrivateKey: %v", err)
		}
		privPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER})
	}
	return pubPEM, privPEM
}

func mustMLDSAPEMs(t *testing.T, params mldsa.Parameters) (pubPEM, privPEM []byte) {
	t.Helper()
	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(%v): %v", params, err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(sk.Public())
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
}

func TestNewFromPEM_ECDSA(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pkcs8 bool
	}{
		{name: "SEC1", pkcs8: false},
		{name: "PKCS8", pkcs8: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pubPEM, privPEM := mustECDSAPEMs(t, tc.pkcs8)
			s, err := NewFromPEM(pubPEM, privPEM)
			if err != nil {
				t.Fatalf("NewFromPEM: %v", err)
			}

			msg := []byte("hello ecdsa")
			h := sha256.Sum256(msg)
			sig, err := s.Sign(rand.Reader, h[:], crypto.SHA256)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			pk, ok := s.Public().(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("Public() = %T, want *ecdsa.PublicKey", s.Public())
			}
			if !ecdsa.VerifyASN1(pk, h[:], sig) {
				t.Fatal("ecdsa.VerifyASN1 failed")
			}

			if _, err := s.Sign(rand.Reader, h[:], nil); err == nil {
				t.Error("Sign with nil opts succeeded, want error")
			}
			if _, err := s.Sign(rand.Reader, h[:], crypto.SHA512); err == nil {
				t.Error("Sign with SHA512 succeeded, want error")
			}
			if _, err := s.Sign(rand.Reader, []byte("short"), crypto.SHA256); err == nil {
				t.Error("Sign with short digest succeeded, want error")
			}
		})
	}
}

func TestNewFromPEM_MLDSA44(t *testing.T) {
	pubPEM, privPEM := mustMLDSAPEMs(t, mldsa.MLDSA44())
	// Also verify harmless trailing whitespace is tolerated.
	privPEM = append(privPEM, '\n', '\n')

	s, err := NewFromPEM(pubPEM, privPEM)
	if err != nil {
		t.Fatalf("NewFromPEM: %v", err)
	}

	pk, ok := s.Public().(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("Public() = %T, want *mldsa.PublicKey", s.Public())
	}
	if pk.Parameters() != mldsa.MLDSA44() {
		t.Fatalf("Parameters() = %v, want ML-DSA-44", pk.Parameters())
	}

	msg := []byte("hello mldsa44")
	for _, opts := range []crypto.SignerOpts{nil, crypto.Hash(0)} {
		sig, err := s.Sign(rand.Reader, msg, opts)
		if err != nil {
			t.Fatalf("Sign(opts=%v): %v", opts, err)
		}
		if err := mldsa.Verify(pk, msg, sig, nil); err != nil {
			t.Fatalf("mldsa.Verify(opts=%v): %v", opts, err)
		}
	}

	if _, err := s.Sign(rand.Reader, msg, crypto.SHA256); err == nil {
		t.Error("Sign with SHA256 opts succeeded for ML-DSA-44, want error")
	}
}

func TestNewFromPrivateKeyPEM_MLDSA44(t *testing.T) {
	_, privPEM := mustMLDSAPEMs(t, mldsa.MLDSA44())
	s, err := NewFromPrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("NewFromPrivateKeyPEM: %v", err)
	}
	pk, ok := s.Public().(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("Public() = %T, want *mldsa.PublicKey", s.Public())
	}
	msg := []byte("posix signer test")
	sig, err := s.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := mldsa.Verify(pk, msg, sig, nil); err != nil {
		t.Fatalf("mldsa.Verify: %v", err)
	}
}

func TestNewFromPEM_Errors(t *testing.T) {
	ecPub1, ecPriv1 := mustECDSAPEMs(t, false)
	ecPub2, _ := mustECDSAPEMs(t, false)
	ml44Pub1, ml44Priv1 := mustMLDSAPEMs(t, mldsa.MLDSA44())
	ml44Pub2, _ := mustMLDSAPEMs(t, mldsa.MLDSA44())
	ml65Pub, ml65Priv := mustMLDSAPEMs(t, mldsa.MLDSA65())
	ml87Pub, ml87Priv := mustMLDSAPEMs(t, mldsa.MLDSA87())

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	edPubDER, _ := x509.MarshalPKIXPublicKey(edPub)
	edPrivDER, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	edPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edPubDER})
	edPrivPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edPrivDER})

	for _, tc := range []struct {
		name    string
		pubPEM  []byte
		privPEM []byte
	}{
		{name: "ecdsa mismatch", pubPEM: ecPub2, privPEM: ecPriv1},
		{name: "mldsa44 mismatch", pubPEM: ml44Pub2, privPEM: ml44Priv1},
		{name: "type mismatch ec pub ml priv", pubPEM: ecPub1, privPEM: ml44Priv1},
		{name: "type mismatch ml pub ec priv", pubPEM: ml44Pub1, privPEM: ecPriv1},
		{name: "mldsa65 rejected", pubPEM: ml65Pub, privPEM: ml65Priv},
		{name: "mldsa87 rejected", pubPEM: ml87Pub, privPEM: ml87Priv},
		{name: "ed25519 rejected", pubPEM: edPubPEM, privPEM: edPrivPEM},
		{name: "invalid pub pem", pubPEM: []byte("not pem"), privPEM: ml44Priv1},
		{name: "invalid priv pem", pubPEM: ml44Pub1, privPEM: []byte("not pem")},
		{name: "trailing garbage", pubPEM: ml44Pub1, privPEM: append(append([]byte{}, ml44Priv1...), []byte("garbage")...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewFromPEM(tc.pubPEM, tc.privPEM); err == nil {
				t.Errorf("NewFromPEM(%s) succeeded, want error", tc.name)
			}
		})
	}
}
