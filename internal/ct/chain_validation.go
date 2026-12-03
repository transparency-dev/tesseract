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

package ct

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"filippo.io/sunlight/chain"
	"github.com/transparency-dev/tesseract/internal/x509util"
)

// maxCrtShLinks is the maximum number of crt.sh links included in chain
// validation errors. It matches filippo.io/sunlight/chain's unexported
// maxChainLength (10) so oversized rejected chains never trigger unbounded
// hashing or log and HTTP response amplification. When a chain exceeds this
// length, only the first and last maxCrtShLinks/2 certificates are linked.
const maxCrtShLinks = 10

// ParseExtKeyUsage parses an extended key usage name into a chain.ExtKeyUsage.
// Only "" (allowing all EKUs), "ServerAuth", and
// "BrandIndicatorForMessageIdentification" are supported.
func ParseExtKeyUsage(ku string) (chain.ExtKeyUsage, error) {
	switch ku {
	case "":
		return "", nil
	case "ServerAuth":
		return chain.ServerAuth, nil
	case "BrandIndicatorForMessageIdentification":
		return chain.BrandIndicatorForMessageIdentification, nil
	default:
		return "", fmt.Errorf("unknown extended key usage: %s", ku)
	}
}

// chainValidator contains various parameters for certificate chain validation.
type chainValidator struct {
	// trustedRoots is a pool of certificates that defines the roots the CT log will accept.
	trustedRoots *x509util.PEMCertPool
	// blockedKeys is a list of SHA-256 SPKI fingerprints to reject anywhere in a chain.
	blockedKeys [][sha256.Size]byte
	// currentTime is the time used for checking a certificate's validity period
	// against. If it's zero then time.Now() is used. Only for testing.
	// TODO(phboneff): check if I can remove this or align it with the other time definition.
	currentTime time.Time
	// rejectExpired indicates that expired certificates will be rejected.
	rejectExpired bool
	// rejectUnexpired indicates that certificates that are currently valid or not yet valid will be rejected.
	rejectUnexpired bool
	// notAfterStart is the earliest notAfter date which will be accepted.
	// nil means no lower bound on the accepted range.
	notAfterStart *time.Time
	// notAfterLimit defines the cut off point of notAfter dates - only notAfter
	// dates strictly *before* notAfterLimit will be accepted.
	// nil means no upper bound on the accepted range.
	notAfterLimit *time.Time
	// extKeyUsage is the EKU required on leaves and allowed by intermediates.
	extKeyUsage chain.ExtKeyUsage
}

// NewChainValidator returns a new chainValidator instance.
func NewChainValidator(trustedRoots *x509util.PEMCertPool, blockedKeys [][sha256.Size]byte, rejectExpired, rejectUnexpired bool, notAfterStart, notAfterLimit *time.Time, extKeyUsage chain.ExtKeyUsage) *chainValidator {
	return &chainValidator{
		trustedRoots:    trustedRoots,
		blockedKeys:     blockedKeys,
		rejectExpired:   rejectExpired,
		rejectUnexpired: rejectUnexpired,
		notAfterStart:   notAfterStart,
		notAfterLimit:   notAfterLimit,
		extKeyUsage:     extKeyUsage,
	}
}

// Validate is used by add-chain and add-pre-chain. It checks that the supplied
// DER-encoded chain is of the correct type, chains to a trusted root, and
// satisfies configured policy constraints.
func (cv chainValidator) Validate(rawChain [][]byte, expectingPrecert bool) (*chain.Verified, error) {
	if len(rawChain) == 0 {
		return nil, errors.New("empty chain")
	}

	v := &chain.Verifier{
		ExtKeyUsage: cv.extKeyUsage,
		BlockedKeys: cv.blockedKeys,
	}
	if cv.trustedRoots != nil {
		v.Roots = cv.trustedRoots.Roots()
	}
	if cv.notAfterStart != nil {
		v.NotAfterStart = *cv.notAfterStart
	}
	if cv.notAfterLimit != nil {
		v.NotAfterLimit = *cv.notAfterLimit
	}

	verified, err := v.Verify(rawChain, expectingPrecert)
	if err != nil {
		return nil, fmt.Errorf("failed to verify chain: %v: %s", err, crtShLinks(rawChain))
	}

	now := cv.currentTime
	if now.IsZero() {
		now = time.Now()
	}
	expired := now.After(verified.NotAfter)
	if cv.rejectExpired && expired {
		return nil, errors.New("rejecting expired certificate")
	}
	if cv.rejectUnexpired && !expired {
		return nil, errors.New("rejecting unexpired certificate")
	}

	return verified, nil
}

func (cv chainValidator) Roots() [][]byte {
	if cv.trustedRoots == nil {
		return nil
	}
	return cv.trustedRoots.RawCertificates()
}

func crtShLinks(rawChain [][]byte) string {
	link := func(c []byte) string {
		return fmt.Sprintf("https://crt.sh/?sha256=%x", sha256.Sum256(c))
	}
	if len(rawChain) <= maxCrtShLinks {
		links := make([]string, len(rawChain))
		for i, c := range rawChain {
			links[i] = link(c)
		}
		return strings.Join(links, ", ")
	}
	const half = maxCrtShLinks / 2
	links := make([]string, 0, 2*half+1)
	for _, c := range rawChain[:half] {
		links = append(links, link(c))
	}
	links = append(links, fmt.Sprintf("... (%d omitted)", len(rawChain)-2*half))
	for _, c := range rawChain[len(rawChain)-half:] {
		links = append(links, link(c))
	}
	return strings.Join(links, ", ")
}
