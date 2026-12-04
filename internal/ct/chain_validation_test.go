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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	"filippo.io/sunlight/chain"
	"github.com/transparency-dev/tesseract/internal/testdata"
	"github.com/transparency-dev/tesseract/internal/types/rfc6962"
	"github.com/transparency-dev/tesseract/internal/x509util"
)

func TestParseExtKeyUsage(t *testing.T) {
	for _, tc := range []struct {
		desc        string
		extKeyUsage string
		wantEKU     chain.ExtKeyUsage
		wantErr     bool
	}{
		{
			desc:        "empty",
			extKeyUsage: "",
			wantEKU:     "",
			wantErr:     false,
		},
		{
			desc:        "valid-single",
			extKeyUsage: "ServerAuth",
			wantEKU:     chain.ServerAuth,
			wantErr:     false,
		},
		{
			desc:        "valid-bimi",
			extKeyUsage: "BrandIndicatorForMessageIdentification",
			wantEKU:     chain.BrandIndicatorForMessageIdentification,
			wantErr:     false,
		},
		{
			desc:        "multiple-unsupported",
			extKeyUsage: "ServerAuth,ClientAuth",
			wantErr:     true,
		},
		{
			desc:        "invalid",
			extKeyUsage: "InvalidUsage",
			wantErr:     true,
		},
		{
			desc:        "unsupported-single",
			extKeyUsage: "ClientAuth",
			wantErr:     true,
		},
		{
			desc:        "any-unsupported",
			extKeyUsage: "Any",
			wantErr:     true,
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got, err := ParseExtKeyUsage(tc.extKeyUsage)
			if tc.wantErr {
				if err == nil {
					t.Errorf("ParseExtKeyUsage(%q) = nil, want error", tc.extKeyUsage)
				}
				return
			}
			if err != nil {
				t.Errorf("ParseExtKeyUsage(%q) = %v, want nil", tc.extKeyUsage, err)
			}
			if got != tc.wantEKU {
				t.Errorf("ParseExtKeyUsage(%q) = %q, want %q", tc.extKeyUsage, got, tc.wantEKU)
			}
		})
	}
}

func wipeExtensions(cert *x509.Certificate) *x509.Certificate {
	cert.Extensions = cert.Extensions[:0]
	return cert
}

func makePoisonNonCritical(cert *x509.Certificate) *x509.Certificate {
	// Invalid as a pre-cert because poison extension needs to be marked as critical.
	cert.Extensions = []pkix.Extension{{Id: rfc6962.OIDExtensionCTPoison, Critical: false, Value: asn1.NullBytes}}
	return cert
}

func makePoisonNonNull(cert *x509.Certificate) *x509.Certificate {
	// Invalid as a pre-cert because poison extension is not ASN.1 NULL value.
	cert.Extensions = []pkix.Extension{{Id: rfc6962.OIDExtensionCTPoison, Critical: false, Value: []byte{0x42, 0x42, 0x42}}}
	return cert
}

func TestIsPrecertificate(t *testing.T) {
	var tests = []struct {
		desc        string
		cert        *x509.Certificate
		wantPrecert bool
		wantErr     bool
	}{
		{
			desc:        "valid-precert",
			cert:        pemToCert(t, testdata.PrecertPEMValid),
			wantPrecert: true,
		},
		{
			desc:        "valid-cert",
			cert:        pemToCert(t, testdata.CACertPEM),
			wantPrecert: false,
		},
		{
			desc:        "remove-exts-from-precert",
			cert:        wipeExtensions(pemToCert(t, testdata.PrecertPEMValid)),
			wantPrecert: false,
		},
		{
			desc:        "poison-non-critical",
			cert:        makePoisonNonCritical(pemToCert(t, testdata.PrecertPEMValid)),
			wantPrecert: false,
			wantErr:     true,
		},
		{
			desc:        "poison-non-null",
			cert:        makePoisonNonNull(pemToCert(t, testdata.PrecertPEMValid)),
			wantPrecert: false,
			wantErr:     true,
		},
		{
			desc:        "nil-cert",
			cert:        nil,
			wantPrecert: false,
			wantErr:     true,
		},
	}

	for _, test := range tests {
		gotPrecert, err := x509util.IsPrecertificate(test.cert)
		t.Run(test.desc, func(t *testing.T) {
			if err != nil {
				if !test.wantErr {
					t.Errorf("IsPrecertificate()=%v,%v; want %v,nil", gotPrecert, err, test.wantPrecert)
				}
				return
			}
			if test.wantErr {
				t.Errorf("IsPrecertificate()=%v,%v; want _,%v", gotPrecert, err, test.wantErr)
			}
			if gotPrecert != test.wantPrecert {
				t.Errorf("IsPrecertificate()=%v,%v; want %v,nil", gotPrecert, err, test.wantPrecert)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	fakeCARoots := x509util.NewPEMCertPool()
	if parsed, added := fakeCARoots.AppendCertsFromPEMs([]byte(testdata.FakeCACertPEM)); parsed <= 0 || parsed != added {
		t.Fatal("failed to load fake CA root")
	}
	if parsed, added := fakeCARoots.AppendCertsFromPEMs([]byte(testdata.FakeRootCACertPEM)); parsed <= 0 || parsed != added {
		t.Fatal("failed to load fake CA root")
	}
	if parsed, added := fakeCARoots.AppendCertsFromPEMs([]byte(testdata.CACertPEM)); parsed <= 0 || parsed != added {
		t.Fatal("failed to load CA root")
	}
	if parsed, added := fakeCARoots.AppendCertsFromPEMs([]byte(testdata.RealPrecertIntermediatePEM)); parsed <= 0 || parsed != added {
		t.Fatal("failed to load real intermediate")
	}
	cv := chainValidator{
		trustedRoots: fakeCARoots,
	}

	var tests = []struct {
		desc        string
		chain       [][]byte
		isPrecert   bool
		wantErr     bool
		wantPathLen int
		modifyCV    func(v *chainValidator)
	}{
		{
			desc:    "empty-chain",
			chain:   [][]byte{},
			wantErr: true,
		},
		{
			desc:    "nil-chain",
			chain:   nil,
			wantErr: true,
		},
		{
			desc:    "missing-intermediate-cert",
			chain:   pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM}),
			wantErr: true,
		},
		{
			desc:    "wrong-cert-order",
			chain:   pemsToDERChain(t, []string{testdata.FakeIntermediateCertPEM, testdata.LeafSignedByFakeIntermediateCertPEM}),
			wantErr: true,
		},
		{
			desc:    "unrelated-cert-in-chain",
			chain:   pemsToDERChain(t, []string{testdata.FakeIntermediateCertPEM, testdata.TestCertPEM}),
			wantErr: true,
		},
		{
			desc:    "unrelated-cert-after-chain",
			chain:   pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM, testdata.TestCertPEM}),
			wantErr: true,
		},
		{
			desc:        "valid-chain",
			chain:       pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM}),
			wantPathLen: 3,
		},
		{
			desc:        "valid-chain-with-policyconstraints",
			chain:       pemsToDERChain(t, []string{testdata.LeafCertPEM, testdata.FakeIntermediateWithPolicyConstraintsCertPEM}),
			wantPathLen: 3,
		},
		{
			desc:        "valid-chain-with-policyconstraints-inc-root",
			chain:       pemsToDERChain(t, []string{testdata.LeafCertPEM, testdata.FakeIntermediateWithPolicyConstraintsCertPEM, testdata.FakeRootCACertPEM}),
			wantPathLen: 3,
		},
		{
			desc:        "valid-chain-with-nameconstraints",
			chain:       pemsToDERChain(t, []string{testdata.LeafCertPEM, testdata.FakeIntermediateWithNameConstraintsCertPEM}),
			wantPathLen: 3,
		},
		{
			desc:        "chain-with-invalid-nameconstraints",
			chain:       pemsToDERChain(t, []string{testdata.LeafCertPEM, testdata.FakeIntermediateWithInvalidNameConstraintsCertPEM}),
			wantPathLen: 3,
		},
		{
			desc:        "chain-of-len-4",
			chain:       pemFileToDERChain(t, "../testdata/subleaf.chain"),
			wantPathLen: 4,
		},
		{
			desc:    "misordered-chain-of-len-4",
			chain:   pemFileToDERChain(t, "../testdata/subleaf.misordered.chain"),
			wantErr: true,
		},
		{
			desc:    "reject-eku-not-present-in-cert",
			chain:   pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM}),
			wantErr: true,
			modifyCV: func(v *chainValidator) {
				v.extKeyUsage = chain.BrandIndicatorForMessageIdentification
			},
		},
		{
			desc:        "allow-eku-present-in-cert",
			chain:       pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM}),
			wantPathLen: 3,
			modifyCV: func(v *chainValidator) {
				v.extKeyUsage = chain.ServerAuth
			},
		},
		{
			desc:      "reject-eku-not-present-in-precert",
			chain:     pemsToDERChain(t, []string{testdata.RealPrecertWithEKUPEM}),
			isPrecert: true,
			wantErr:   true,
			modifyCV: func(v *chainValidator) {
				v.extKeyUsage = chain.BrandIndicatorForMessageIdentification
			},
		},
		{
			desc:        "allow-eku-present-in-precert",
			chain:       pemsToDERChain(t, []string{testdata.RealPrecertWithEKUPEM}),
			isPrecert:   true,
			wantPathLen: 2,
			modifyCV: func(v *chainValidator) {
				v.extKeyUsage = chain.ServerAuth
			},
		},
		{
			desc:    "reject-blocked-intermediate-spki",
			chain:   pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM}),
			wantErr: true,
			modifyCV: func(v *chainValidator) {
				interm := pemToCert(t, testdata.FakeIntermediateCertPEM)
				spkiFP := sha256.Sum256(interm.RawSubjectPublicKeyInfo)
				v.blockedKeys = [][sha256.Size]byte{spkiFP}
			},
		},
		{
			desc:    "reject-blocked-root-spki",
			chain:   pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM}),
			wantErr: true,
			modifyCV: func(v *chainValidator) {
				root := pemToCert(t, testdata.FakeCACertPEM)
				spkiFP := sha256.Sum256(root.RawSubjectPublicKeyInfo)
				v.blockedKeys = [][sha256.Size]byte{spkiFP}
			},
		},
		{
			desc:    "reject-blocked-root-spki-inc-root",
			chain:   pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM, testdata.FakeCACertPEM}),
			wantErr: true,
			modifyCV: func(v *chainValidator) {
				root := pemToCert(t, testdata.FakeCACertPEM)
				spkiFP := sha256.Sum256(root.RawSubjectPublicKeyInfo)
				v.blockedKeys = [][sha256.Size]byte{spkiFP}
			},
		},
		{
			desc:    "reject-blocked-leaf-spki",
			chain:   pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM}),
			wantErr: true,
			modifyCV: func(v *chainValidator) {
				leaf := pemToCert(t, testdata.LeafSignedByFakeIntermediateCertPEM)
				spkiFP := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
				v.blockedKeys = [][sha256.Size]byte{spkiFP}
			},
		},
		{
			desc:    "precert-submitted-as-cert",
			chain:   pemsToDERChain(t, []string{testdata.PrecertPEMValid}),
			wantErr: true,
		},
		{
			desc:      "cert-submitted-as-precert",
			chain:     pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM}),
			isPrecert: true,
			wantErr:   true,
		},
	}
	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			cvv := cv
			if test.modifyCV != nil {
				test.modifyCV(&cvv)
			}
			got, err := cvv.Validate(test.chain, test.isPrecert)
			if err != nil {
				if !test.wantErr {
					t.Errorf("chainValidator.Validate()=%v,%v; want _,nil", got, err)
				}
				return
			}
			if test.wantErr {
				t.Errorf("chainValidator.Validate()=%v,%v; want _,non-nil", got, err)
				return
			}
			if len(got.Chain) != test.wantPathLen {
				t.Errorf("|chainValidator.Validate()|=%d; want %d", len(got.Chain), test.wantPathLen)
			}
		})
	}

	t.Run("chain-too-long-truncates-crtsh", func(t *testing.T) {
		const n = maxCrtShLinks + 3
		oversized := make([][]byte, n)
		for i := range oversized {
			oversized[i] = []byte{byte(i)}
		}
		_, err := cv.Validate(oversized, false)
		if err == nil {
			t.Fatalf("Validate(%d certs) = nil, want error", n)
		}
		got := err.Error()
		const half = maxCrtShLinks / 2
		wantOmitted := fmt.Sprintf("... (%d omitted)", n-2*half)
		if !strings.Contains(got, wantOmitted) {
			t.Errorf("Validate(%d certs) error = %q, want %q", n, got, wantOmitted)
		}
		if count := strings.Count(got, "https://crt.sh/?sha256="); count != 2*half {
			t.Errorf("Validate(%d certs) error has %d crt.sh links, want %d", n, count, 2*half)
		}
		for i, c := range oversized {
			link := fmt.Sprintf("https://crt.sh/?sha256=%x", sha256.Sum256(c))
			wantPresent := i < half || i >= n-half
			if strings.Contains(got, link) != wantPresent {
				t.Errorf("cert %d link present = %t, want %t", i, !wantPresent, wantPresent)
			}
		}
	})
}

func TestNotAfterRange(t *testing.T) {
	fakeCARoots := x509util.NewPEMCertPool()
	if parsed, added := fakeCARoots.AppendCertsFromPEMs([]byte(testdata.FakeCACertPEM)); parsed <= 0 || parsed != added {
		t.Fatal("failed to load fake root")
	}
	cv := chainValidator{
		trustedRoots:  fakeCARoots,
		rejectExpired: false,
	}

	chain := pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM})

	var tests = []struct {
		desc          string
		chain         [][]byte
		notAfterStart time.Time
		notAfterLimit time.Time
		wantErr       bool
	}{
		{
			desc:  "valid-chain, no range",
			chain: chain,
		},
		{
			desc:          "valid-chain, valid range",
			chain:         chain,
			notAfterStart: time.Date(2018, 1, 1, 0, 0, 0, 0, time.UTC),
			notAfterLimit: time.Date(2020, 7, 1, 0, 0, 0, 0, time.UTC),
		},
		{
			desc:          "before valid range",
			chain:         chain,
			notAfterStart: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
			wantErr:       true,
		},
		{
			desc:          "after valid range",
			chain:         chain,
			notAfterLimit: time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC),
			wantErr:       true,
		},
	}
	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			cvv := cv
			if !test.notAfterStart.IsZero() {
				cvv.notAfterStart = &test.notAfterStart
			}
			if !test.notAfterLimit.IsZero() {
				cvv.notAfterLimit = &test.notAfterLimit
			}
			got, err := cvv.Validate(test.chain, false)
			if err != nil {
				if !test.wantErr {
					t.Errorf("chainValidator.Validate()=%v,%v; want _,nil", got, err)
				}
				return
			}
			if test.wantErr {
				t.Errorf("chainValidator.Validate()=%v,%v; want _,non-nil", got, err)
			}
		})
	}
}

func TestRejectExpiredUnexpired(t *testing.T) {
	fakeCARoots := x509util.NewPEMCertPool()
	// Validity period: Jul 11, 2016 - Jul 11, 2017.
	if parsed, added := fakeCARoots.AppendCertsFromPEMs([]byte(testdata.FakeCACertPEM)); parsed <= 0 || parsed != added {
		t.Fatal("failed to load fake root")
	}
	// Validity period: May 13, 2016 - Jul 12, 2019.
	derChain := pemsToDERChain(t, []string{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM})
	cv := chainValidator{
		trustedRoots: fakeCARoots,
		extKeyUsage:  chain.ServerAuth,
	}
	beforeValidPeriod := time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)
	currentValidPeriod := time.Date(2017, 1, 1, 0, 0, 0, 0, time.UTC)
	afterValidPeriod := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		desc            string
		rejectExpired   bool
		rejectUnexpired bool
		now             time.Time
		wantErr         string
	}{
		// No flags: accept anything.
		{
			desc: "no-reject-current",
			now:  currentValidPeriod,
		},
		{
			desc: "no-reject-after",
			now:  afterValidPeriod,
		},
		{
			desc: "no-reject-before",
			now:  beforeValidPeriod,
		},
		// Reject-Expired: only allow currently-valid and not yet valid
		{
			desc:          "reject-expired-current",
			rejectExpired: true,
			now:           currentValidPeriod,
		},
		{
			desc:          "reject-expired-after",
			rejectExpired: true,
			now:           afterValidPeriod,
			wantErr:       "rejecting expired certificate",
		},
		{
			desc:          "reject-expired-before",
			rejectExpired: true,
			now:           beforeValidPeriod,
		},
		// Reject-Unexpired: only allow expired
		{
			desc:            "reject-non-expired-after",
			rejectUnexpired: true,
			now:             afterValidPeriod,
		},
		{
			desc:            "reject-non-expired-before",
			rejectUnexpired: true,
			now:             beforeValidPeriod,
			wantErr:         "rejecting unexpired certificate",
		},
		{
			desc:            "reject-non-expired-current",
			rejectUnexpired: true,
			now:             currentValidPeriod,
			wantErr:         "rejecting unexpired certificate",
		},
		// Reject-Expired AND Reject-Unexpired: nothing allowed
		{
			desc:            "reject-all-after",
			rejectExpired:   true,
			rejectUnexpired: true,
			now:             afterValidPeriod,
			wantErr:         "rejecting expired certificate",
		},
		{
			desc:            "reject-all-before",
			rejectExpired:   true,
			rejectUnexpired: true,
			now:             beforeValidPeriod,
			wantErr:         "rejecting unexpired certificate",
		},
		{
			desc:            "reject-all-current",
			rejectExpired:   true,
			rejectUnexpired: true,
			now:             currentValidPeriod,
			wantErr:         "rejecting unexpired certificate",
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			cv.currentTime = tc.now
			cv.rejectExpired = tc.rejectExpired
			cv.rejectUnexpired = tc.rejectUnexpired
			_, err := cv.Validate(derChain, false)
			if err != nil {
				if len(tc.wantErr) == 0 {
					t.Errorf("chainValidator.Validate()=_,%v; want _,nil", err)
				} else if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("chainValidator.Validate()=_,%v; want err containing %q", err, tc.wantErr)
				}
			} else if len(tc.wantErr) != 0 {
				t.Errorf("chainValidator.Validate()=_,nil; want err containing %q", tc.wantErr)
			}
		})
	}
}

// Builds a chain of DER-encoded certs.
// Note: ordering is important
func pemsToDERChain(t testing.TB, pemCerts []string) [][]byte {
	t.Helper()
	chain := make([][]byte, 0, len(pemCerts))
	for _, pemCert := range pemCerts {
		cert := pemToCert(t, pemCert)
		chain = append(chain, cert.Raw)
	}
	return chain
}

func pemToCert(t testing.TB, pemData string) *x509.Certificate {
	t.Helper()
	bytes, rest := pem.Decode([]byte(pemData))
	if len(rest) > 0 {
		t.Fatalf("Extra data after PEM: %v", rest)
		return nil
	}

	cert, err := x509.ParseCertificate(bytes.Bytes)
	if err != nil {
		t.Fatalf("x509.ParseCertificate(): %v", err)
	}

	return cert
}

func pemFileToDERChain(t *testing.T, filename string) [][]byte {
	t.Helper()
	rawChain, err := x509util.ReadPossiblePEMFile(filename, "CERTIFICATE")
	if err != nil {
		t.Fatalf("failed to load testdata: %v", err)
	}
	return rawChain
}

// chainFromPEMs builds a chain from a list of PEMs.
func chainFromPEMs(t *testing.T, pems ...string) [][]byte {
	t.Helper()
	var chain [][]byte
	for _, p := range pems {
		pb := []byte(p)
		for len(p) > 0 {
			var block *pem.Block
			block, pb = pem.Decode(pb)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				continue
			}
			chain = append(chain, block.Bytes)
		}
	}

	return chain
}

// Validate a chain including a pre-issuer.
// Precertificate Signing Certificates are not supported for precertificates by
// filippo.io/sunlight/chain (allowed by static-ct-api@v1.1.0 and sunset by
// CA/B Forum Ballot SC-092), whereas a regular certificate issued by one is
// accepted when no EKU is required so any misissuance remains observable.
func TestPreIssuedCert(t *testing.T) {
	rawChain := chainFromPEMs(t, []string{
		testdata.PreCertFromPreIntermediate,
		testdata.PreIntermediateFromRoot,
		testdata.CACertPEM}...)

	roots := x509util.NewPEMCertPool()
	if parsed, added := roots.AppendCertsFromPEMs([]byte(testdata.CACertPEM)); parsed <= 0 || parsed != added {
		t.Fatalf("failed to parse root cert")
	}

	for _, tc := range []struct {
		desc      string
		eku       chain.ExtKeyUsage
		chain     [][]byte
		isPrecert bool
		wantErr   string
	}{
		{
			desc:      "precert no EKU specified",
			chain:     rawChain,
			isPrecert: true,
			wantErr:   "Precertificate Signing Certificates are not supported",
		}, {
			desc:      "precert EKU ServerAuth",
			eku:       chain.ServerAuth,
			chain:     rawChain,
			isPrecert: true,
			wantErr:   "Precertificate Signing Certificates are not supported",
		}, {
			// This shouldn't happen with production intermediates, but should
			// be transparently discoverable in CT logs if it ever happens, so
			// we allow them in when no EKU is required.
			desc: "pre-intermediate issues end-cert",
			chain: chainFromPEMs(t, []string{
				testdata.CertFromPreIntermediate,
				testdata.PreIntermediateFromRoot,
				testdata.CACertPEM}...),
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			cv := chainValidator{
				trustedRoots: roots,
				extKeyUsage:  tc.eku,
			}
			_, err := cv.Validate(tc.chain, tc.isPrecert)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Validate() = %v, want error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}
