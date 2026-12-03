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

package x509util

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"

	"filippo.io/sunlight/chain"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// String for certificate blocks in BEGIN / END PEM headers
const pemCertificateBlockType string = "CERTIFICATE"

// PEMCertPool is a concurrency-safe set of trusted root certificates backed by
// filippo.io/sunlight/chain.Roots. It also keeps the raw DER certificates so
// they can be served by the get-roots endpoint.
type PEMCertPool struct {
	mu sync.RWMutex
	// maps from sha-256 to presence, used for dup detection
	seen        map[[sha256.Size]byte]struct{}
	rawCerts    [][]byte
	roots       *chain.Roots
	blockedKeys [][sha256.Size]byte
}

// NewPEMCertPool creates a new, empty, instance of PEMCertPool.
// Certificates whose SubjectPublicKeyInfo SHA-256 hash is in blockedKeys are
// skipped when adding certificates to the pool.
func NewPEMCertPool(blockedKeys ...[sha256.Size]byte) *PEMCertPool {
	return &PEMCertPool{
		seen:        make(map[[sha256.Size]byte]struct{}),
		roots:       &chain.Roots{},
		blockedKeys: slices.Clone(blockedKeys),
	}
}

// extractSPKI returns the raw DER SubjectPublicKeyInfo from a DER certificate
// without using crypto/x509, so legacy trust anchors (e.g. negative serial
// numbers) accepted by filippo.io/sunlight/chain.Roots.Add are supported.
// TODO: replace if filippo.io/sunlight/chain exposes trust anchor SPKI filtering.
func extractSPKI(der []byte) ([]byte, bool) {
	input := cryptobyte.String(der)
	var cert, tbs, spki cryptobyte.String
	if !input.ReadASN1(&cert, cryptobyte_asn1.SEQUENCE) ||
		!cert.ReadASN1(&tbs, cryptobyte_asn1.SEQUENCE) ||
		!tbs.SkipOptionalASN1(cryptobyte_asn1.Tag(0).Constructed().ContextSpecific()) || // version
		!tbs.SkipASN1(cryptobyte_asn1.INTEGER) || // serialNumber
		!tbs.SkipASN1(cryptobyte_asn1.SEQUENCE) || // signature
		!tbs.SkipASN1(cryptobyte_asn1.SEQUENCE) || // issuer
		!tbs.SkipASN1(cryptobyte_asn1.SEQUENCE) || // validity
		!tbs.SkipASN1(cryptobyte_asn1.SEQUENCE) || // subject
		!tbs.ReadASN1Element(&spki, cryptobyte_asn1.SEQUENCE) { // subjectPublicKeyInfo
		return nil, false
	}
	return spki, true
}

// AddDERs adds DER-encoded root certificates to the pool.
//
// Each certificate is checked with chain.Roots.Add before being accepted.
// Certificates that cannot be used as trust anchors, or whose SPKI hash is in
// blockedKeys, are skipped with a warning. When new certificates are added, a
// new immutable chain.Roots snapshot is built and swapped in so concurrent
// readers never observe partial updates.
//
// Returns the number of certificates accepted by chain.Roots.Add and the
// number of new certificates added to the pool.
func (p *PEMCertPool) AddDERs(ders [][]byte) (parsed, added int) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var toAdd [][]byte

	for _, der := range ders {
		fingerprint := sha256.Sum256(der)
		if _, ok := p.seen[fingerprint]; ok {
			parsed++
			continue
		}

		// chain.Roots has no standalone validation function and cannot be mutated
		// while concurrent Verifier.Verify calls hold a reference to p.roots.
		// Probe with a throwaway Roots so we skip invalid certs and avoid
		// rebuilding p.roots when no valid new certs are added.
		if err := new(chain.Roots).Add(der); err != nil {
			crtsh := fmt.Sprintf("https://crt.sh/?sha256=%x", fingerprint)
			slog.WarnContext(context.Background(), "error parsing root certificate", slog.String("crtsh", crtsh), slog.Any("error", err))
			continue
		}
		parsed++

		if len(p.blockedKeys) > 0 {
			spki, ok := extractSPKI(der)
			if !ok {
				crtsh := fmt.Sprintf("https://crt.sh/?sha256=%x", fingerprint)
				slog.WarnContext(context.Background(), "skipping root certificate: failed to extract SPKI", slog.String("crtsh", crtsh))
				continue
			}
			if spkiFP := sha256.Sum256(spki); slices.Contains(p.blockedKeys, spkiFP) {
				slog.WarnContext(context.Background(), "skipping blocked root certificate", slog.String("spki_fingerprint", hex.EncodeToString(spkiFP[:])))
				continue
			}
		}

		p.seen[fingerprint] = struct{}{}
		toAdd = append(toAdd, bytes.Clone(der))
	}

	if len(toAdd) > 0 {
		newRaw := slices.Concat(p.rawCerts, toAdd)
		newRoots := &chain.Roots{}
		for _, der := range newRaw {
			// All certificates in newRaw were already validated by chain.Roots.Add.
			_ = newRoots.Add(der)
		}
		p.rawCerts = newRaw
		p.roots = newRoots
	}

	return parsed, len(toAdd)
}

// AppendCertsFromPEMs adds certs to the pool from byte slices assumed to contain PEM encoded data.
// Skips over non certificate blocks in the data, and certificates that cannot be loaded as trust anchors.
// Returns the total number of valid certificates and the number added to the pool.
func (p *PEMCertPool) AppendCertsFromPEMs(pems ...[]byte) (parsed, added int) {
	var ders [][]byte
	for _, pemCerts := range pems {
		for len(pemCerts) > 0 {
			var block *pem.Block
			block, pemCerts = pem.Decode(pemCerts)
			if block == nil {
				break
			}
			if block.Type != pemCertificateBlockType || len(block.Headers) != 0 {
				continue
			}
			ders = append(ders, block.Bytes)
		}
	}

	return p.AddDERs(ders)
}

// AppendCertsFromPEMFile adds certs from a file that contains concatenated PEM data.
func (p *PEMCertPool) AppendCertsFromPEMFile(pemFile string) error {
	pemData, err := os.ReadFile(pemFile)
	if err != nil {
		return fmt.Errorf("failed to load PEM certs file: %v", err)
	}

	if parsed, _ := p.AppendCertsFromPEMs(pemData); parsed <= 0 {
		return errors.New("failed to parse PEM certs file")
	}
	return nil
}

// Roots returns an immutable chain.Roots snapshot safe for concurrent verification.
// Callers must not call Add on the returned Roots.
func (p *PEMCertPool) Roots() *chain.Roots {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.roots
}

// RawCertificates returns the DER-encoded certificates in this pool.
// Callers must not modify the returned slice or its elements.
func (p *PEMCertPool) RawCertificates() [][]byte {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.rawCerts
}
