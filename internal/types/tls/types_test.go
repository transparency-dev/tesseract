// Copyright 2016 Google LLC. All Rights Reserved.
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

package tls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"testing"
)

func TestHashAlgorithmString(t *testing.T) {
	var tests = []struct {
		algo HashAlgorithm
		want string
	}{
		{SHA256, "SHA256"},
		{SHA384, "SHA384"},
		{SHA512, "SHA512"},
		{99, "UNKNOWN(99)"},
	}
	for _, test := range tests {
		if got := test.algo.String(); got != test.want {
			t.Errorf("%v.String()=%q; want %q", test.algo, got, test.want)
		}
	}
}

func TestSignatureAlgorithmString(t *testing.T) {
	var tests = []struct {
		algo SignatureAlgorithm
		want string
	}{
		{Anonymous, "Anonymous"},
		{ECDSA, "ECDSA"},
		{99, "UNKNOWN(99)"},
	}
	for _, test := range tests {
		if got := test.algo.String(); got != test.want {
			t.Errorf("%v.String()=%q; want %q", test.algo, got, test.want)
		}
	}
}

func TestDigitallySignedString(t *testing.T) {
	var tests = []struct {
		ds   DigitallySigned
		want string
	}{
		{
			ds:   DigitallySigned{Algorithm: SignatureAndHashAlgorithm{Hash: SHA256, Signature: ECDSA}, Signature: []byte{0x01, 0x02}},
			want: "Signature: HashAlgo=SHA256 SignAlgo=ECDSA Value=0102",
		},
		{
			ds:   DigitallySigned{Algorithm: MLDSA44, Signature: []byte{0xaa, 0xbb}},
			want: "Signature: Algorithm=MLDSA44 Value=aabb",
		},
		{
			ds:   DigitallySigned{Algorithm: SignatureAndHashAlgorithm{Hash: 99, Signature: 99}, Signature: []byte{0x03, 0x04}},
			want: "Signature: HashAlgo=UNKNOWN(99) SignAlgo=UNKNOWN(99) Value=0304",
		},
	}
	for _, test := range tests {
		if got := test.ds.String(); got != test.want {
			t.Errorf("%v.String()=%q; want %q", test.ds, got, test.want)
		}
	}
}

func TestSignatureAlgorithm(t *testing.T) {
	for _, test := range []struct {
		name string
		key  crypto.PublicKey
		want SignatureAlgorithm
	}{
		{name: "ECDSA", key: new(ecdsa.PublicKey), want: ECDSA},
		{name: "Other", key: "foo", want: Anonymous},
	} {
		if got := SignatureAlgorithmFromPubKey(test.key); got != test.want {
			t.Errorf("%v: SignatureAlgorithm() = %v, want %v", test.name, got, test.want)
		}
	}
}

func TestSignatureAndHashAlgorithmFromPubKey(t *testing.T) {
	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(MLDSA44): %v", err)
	}
	mldsa65Key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(MLDSA65): %v", err)
	}
	mldsa87Key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(MLDSA87): %v", err)
	}

	for _, test := range []struct {
		name      string
		key       crypto.PublicKey
		want      SignatureAndHashAlgorithm
		wantWire  []byte
		wantError bool
	}{
		{
			name:     "ECDSA",
			key:      new(ecdsa.PublicKey),
			want:     SignatureAndHashAlgorithm{Hash: SHA256, Signature: ECDSA},
			wantWire: []byte{0x04, 0x03},
		},
		{
			name:     "ML-DSA-44",
			key:      mldsa44Key.Public(),
			want:     MLDSA44,
			wantWire: []byte{0x09, 0x04},
		},
		{
			name:      "ML-DSA-65 unsupported",
			key:       mldsa65Key.Public(),
			wantError: true,
		},
		{
			name:      "ML-DSA-87 unsupported",
			key:       mldsa87Key.Public(),
			wantError: true,
		},
		{
			name:      "Other unsupported",
			key:       "foo",
			wantError: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := SignatureAndHashAlgorithmFromPubKey(test.key)
			if test.wantError {
				if err == nil {
					t.Fatalf("SignatureAndHashAlgorithmFromPubKey() = %v, nil; want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("SignatureAndHashAlgorithmFromPubKey() err = %v; want nil", err)
			}
			if got != test.want {
				t.Fatalf("SignatureAndHashAlgorithmFromPubKey() = %v; want %v", got, test.want)
			}
			wire, err := Marshal(got)
			if err != nil {
				t.Fatalf("Marshal(%v) err = %v", got, err)
			}
			if !bytes.Equal(wire, test.wantWire) {
				t.Fatalf("Marshal(%v) = %x; want %x", got, wire, test.wantWire)
			}
		})
	}
}
