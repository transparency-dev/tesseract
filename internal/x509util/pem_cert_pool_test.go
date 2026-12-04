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

package x509util_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"sync"
	"testing"
	"time"

	"filippo.io/sunlight/chain"
	"github.com/transparency-dev/tesseract/internal/x509util"
)

func TestAppendCertsFromPEMs(t *testing.T) {
	tests := []struct {
		name       string
		pems       [][]byte
		wantParsed int
		wantAdded  int
	}{
		{
			name:       "single-cert-from-pem",
			pems:       [][]byte{[]byte(pemCACert)},
			wantParsed: 1,
			wantAdded:  1,
		},
		{
			name:       "single-cert-with-other-stuff",
			pems:       [][]byte{[]byte(pemCACertWithOtherStuff)},
			wantParsed: 1,
			wantAdded:  1,
		},
		{
			name:       "duplicate-cert-from-pems",
			pems:       [][]byte{[]byte(pemCACertDuplicated)},
			wantParsed: 2,
			wantAdded:  1,
		},
		{
			name:       "multiple-certs-from-pem",
			pems:       [][]byte{[]byte(pemCACertMultiple)},
			wantParsed: 2,
			wantAdded:  2,
		},
		{
			name:       "multiple-certs-from-pems",
			pems:       [][]byte{[]byte(pemCACert), []byte(pemCACertMultiple)},
			wantParsed: 3,
			wantAdded:  2,
		},
		{
			name:       "empty",
			pems:       [][]byte{},
			wantParsed: 0,
			wantAdded:  0,
		},
		{
			name:       "bad-from-pem",
			pems:       [][]byte{[]byte(pemCACertBad)},
			wantParsed: 0,
			wantAdded:  0,
		},
		{
			name:       "bad-and-empty-from-pems",
			pems:       [][]byte{[]byte(pemUnknownBlockType), []byte(pemCACertBad), []byte(pemCACert)},
			wantParsed: 1,
			wantAdded:  1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := x509util.NewPEMCertPool()
			gotParsed, gotAdded := p.AppendCertsFromPEMs(tt.pems...)
			poolLen := len(p.RawCertificates())
			if gotParsed != tt.wantParsed || gotAdded != tt.wantAdded {
				t.Errorf("AppendCertsFromPEMs() = (%v, %v), want (%v, %v)", gotParsed, gotAdded, tt.wantParsed, tt.wantAdded)
			}
			if gotAdded != poolLen {
				t.Errorf("AppendCertsFromPEMs added %v certs, but pool only has %v certs", gotAdded, poolLen)
			}
		})
	}
}

func TestAddDERs(t *testing.T) {
	c0 := parsePEM(t, pemCACert).Raw
	c1 := parsePEM(t, pemFakeCACert).Raw

	pool := x509util.NewPEMCertPool()

	// Cumulative calls to AddDERs verify cross-call deduplication via p.seen.
	steps := []struct {
		ders       [][]byte
		wantParsed int
		wantAdded  int
		wantRaw    [][]byte
	}{
		{ders: nil, wantParsed: 0, wantAdded: 0, wantRaw: [][]byte{}},
		{ders: [][]byte{c0}, wantParsed: 1, wantAdded: 1, wantRaw: [][]byte{c0}},
		{ders: [][]byte{c0}, wantParsed: 1, wantAdded: 0, wantRaw: [][]byte{c0}},
		{ders: [][]byte{c0, c1, c1}, wantParsed: 3, wantAdded: 1, wantRaw: [][]byte{c0, c1}},
		{ders: [][]byte{c1}, wantParsed: 1, wantAdded: 0, wantRaw: [][]byte{c0, c1}},
	}

	for i, step := range steps {
		gotParsed, gotAdded := pool.AddDERs(step.ders)
		if gotParsed != step.wantParsed || gotAdded != step.wantAdded {
			t.Errorf("step %d: AddDERs() = (%d, %d), want (%d, %d)", i, gotParsed, gotAdded, step.wantParsed, step.wantAdded)
		}
		if got := pool.RawCertificates(); !slices.EqualFunc(got, step.wantRaw, bytes.Equal) {
			t.Errorf("step %d: RawCertificates() has %d certs, want %d matching expected DERs", i, len(got), len(step.wantRaw))
		}
	}
}

func parsePEM(t *testing.T, pemCert string) *x509.Certificate {
	var block *pem.Block
	block, _ = pem.Decode([]byte(pemCert))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
		t.Fatal("No PEM data found")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("Failed to parse PEM certificate: %v", err)
	}
	return cert
}

func TestPEMCertPoolBlockedSPKIs(t *testing.T) {
	caCert := parsePEM(t, pemCACert)
	fakeCACert := parsePEM(t, pemFakeCACert)
	blockedSPKI := sha256.Sum256(caCert.RawSubjectPublicKeyInfo)

	pool := x509util.NewPEMCertPool(blockedSPKI)
	parsed, added := pool.AppendCertsFromPEMs([]byte(pemCACert), []byte(pemFakeCACert))
	if parsed != 2 || added != 1 {
		t.Fatalf("AppendCertsFromPEMs() = (%d, %d), want (2, 1)", parsed, added)
	}
	if got := pool.RawCertificates(); !slices.EqualFunc(got, [][]byte{fakeCACert.Raw}, bytes.Equal) {
		t.Errorf("RawCertificates() has %d certs, want only allowed cert", len(got))
	}
}

func TestPEMCertPoolNegativeSerial(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(): %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x11223344556677),
		Subject:               pkix.Name{CommonName: "Negative Serial Root"},
		NotBefore:             time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(): %v", err)
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("x509.MarshalPKIXPublicKey(): %v", err)
	}
	// Flip the high bit of the DER-encoded serial number to make it negative
	// (e.g. EC-ACC). Trust anchor self-signatures are not verified.
	posSerial := []byte{0x02, 0x07, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
	negSerial := []byte{0x02, 0x07, 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
	if bytes.Count(der, posSerial) != 1 {
		t.Fatalf("expected serial bytes once in DER")
	}
	der = bytes.Replace(der, posSerial, negSerial, 1)
	if _, err := x509.ParseCertificate(der); err == nil {
		t.Fatal("expected crypto/x509.ParseCertificate to reject negative serial number")
	}

	pool := x509util.NewPEMCertPool()
	if parsed, added := pool.AddDERs([][]byte{der}); parsed != 1 || added != 1 {
		t.Fatalf("AddDERs() = (%d, %d), want (1, 1)", parsed, added)
	}

	blockedPool := x509util.NewPEMCertPool(sha256.Sum256(spkiDER))
	if parsed, added := blockedPool.AddDERs([][]byte{der}); parsed != 1 || added != 0 {
		t.Fatalf("blocked AddDERs() = (%d, %d), want (1, 0)", parsed, added)
	}
}

func TestPEMCertPoolConcurrent(t *testing.T) {
	certs := [][]byte{parsePEM(t, pemCACert).Raw, parsePEM(t, pemFakeCACert).Raw}
	pool := x509util.NewPEMCertPool()

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				v := &chain.Verifier{Roots: pool.Roots()}
				_, _ = v.Verify([][]byte{certs[0]}, false)
				for _, raw := range pool.RawCertificates() {
					_ = len(raw)
				}
			}
		})
	}
	for _, der := range certs {
		pool.AddDERs([][]byte{der})
	}
	wg.Wait()
	if got := len(pool.RawCertificates()); got != 2 {
		t.Errorf("len(RawCertificates()) = %d, want 2", got)
	}
}
