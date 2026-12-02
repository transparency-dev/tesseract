// Copyright 2024 The Tessera authors. All Rights Reserved.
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

package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	tfl "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/tesseract/internal/ct"
	"github.com/transparency-dev/tesseract/internal/types/rfc6962"
	"github.com/transparency-dev/tesseract/internal/types/staticct"
	tlstypes "github.com/transparency-dev/tesseract/internal/types/tls"
	"github.com/transparency-dev/tesseract/internal/x509util"
	"golang.org/x/mod/sumdb/note"
)

func TestLeafGenerator(t *testing.T) {
	// Load intermediate CA certificate from test data.
	intermediateCACert, err := loadIntermediateCACert("./testdata/test_intermediate_ca_cert.pem")
	if err != nil {
		t.Fatalf("Failed to load intermediate CA certificate: %v", err)
	}

	// Load intermediate CA private key from test data.
	caKey, err := loadPrivateKey("./testdata/test_intermediate_ca_private_key.pem")
	if err != nil {
		t.Fatalf("Failed to load intermediate CA private key: %v", err)
	}

	// Load leaf certificate signing private key.
	leafCertPrivateKey, err := loadPrivateKey("./testdata/test_leaf_cert_signing_private_key.pem")
	if err != nil {
		t.Fatalf("Failed to load private key: %v", err)
	}

	vs := make(map[string]bool)

	// Always generate new values.
	func() {
		gN := newLeafGenerator(0, 0, intermediateCACert, caKey, leafCertPrivateKey)
		for range 256 {
			l := gN()
			s, err := json.MarshalIndent(l, "", "  ")
			if err != nil {
				t.Fatalf("Failed to marshal leaf: %v", err)
			}
			vs[string(s)] = true
		}
	}()

	func() {
		// Always generate duplicate.
		gD := newLeafGenerator(256, 1.0, intermediateCACert, caKey, leafCertPrivateKey)
		for range 256 {
			l := gD()
			s, err := json.MarshalIndent(l, "", "  ")
			if err != nil {
				t.Fatalf("Failed to marshal leaf: %v", err)
			}
			if !vs[string(s)] {
				t.Error("Expected duplicate")
			}
		}
	}()
}

func TestCertificateGeneratorDeterministic(t *testing.T) {
	// Load intermediate CA certificate from test data.
	intermediateCACert, err := loadIntermediateCACert("./testdata/test_intermediate_ca_cert.pem")
	if err != nil {
		t.Fatalf("Failed to load intermediate CA certificate: %v", err)
	}

	// Load intermediate CA private key from test data.
	caKey, err := loadPrivateKey("./testdata/test_intermediate_ca_private_key.pem")
	if err != nil {
		t.Fatalf("Failed to load intermediate CA private key: %v", err)
	}

	// Load leaf certificate signing private key.
	leafCertPrivateKey, err := loadPrivateKey("./testdata/test_leaf_cert_signing_private_key.pem")
	if err != nil {
		t.Fatalf("Failed to load private key: %v", err)
	}

	certGen := newChainGenerator(intermediateCACert, caKey, publicKey(leafCertPrivateKey))

	cert0 := certGen.certificate(0)
	cert1 := certGen.certificate(0)

	if len(cert0) == 0 || len(cert1) == 0 {
		t.Error("Certificate is empty")
	}

	if !bytes.Equal(cert0, cert1) {
		t.Errorf("Certificates generator did not generate deterministic certificates")
	}
}

type fixedTimeSource time.Time

func (f fixedTimeSource) Now() time.Time { return time.Time(f) }

func TestMLDSA44Verifiers(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	b64Pub := base64.StdEncoding.EncodeToString(pubDER)
	origin := "example.com/mldsa-log"

	t.Run("checkpoint verifier", func(t *testing.T) {
		v, err := logSigVerifier(origin, b64Pub)
		if err != nil {
			t.Fatalf("logSigVerifier: %v", err)
		}
		cpS, err := ct.NewCpSigner(priv, origin, fixedTimeSource(time.Unix(1700000000, 0).UTC()))
		if err != nil {
			t.Fatalf("NewCpSigner: %v", err)
		}
		root := sha256.Sum256([]byte("tree-root"))
		cpBody := string(tfl.Checkpoint{Origin: origin, Size: 7, Hash: root[:]}.Marshal())
		signed, err := note.Sign(&note.Note{Text: cpBody}, cpS)
		if err != nil {
			t.Fatalf("note.Sign: %v", err)
		}
		if _, err := note.Open(signed, note.VerifierList(v)); err != nil {
			t.Fatalf("note.Open failed: %v", err)
		}
	})

	t.Run("add-chain SCT verifier", func(t *testing.T) {
		intermediateCACert, err := loadIntermediateCACert("./testdata/test_intermediate_ca_cert.pem")
		if err != nil {
			t.Fatalf("loadIntermediateCACert: %v", err)
		}
		caKey, err := loadPrivateKey("./testdata/test_intermediate_ca_private_key.pem")
		if err != nil {
			t.Fatalf("loadPrivateKey(ca): %v", err)
		}
		leafKey, err := loadPrivateKey("./testdata/test_leaf_cert_signing_private_key.pem")
		if err != nil {
			t.Fatalf("loadPrivateKey(leaf): %v", err)
		}

		req := newChainGenerator(intermediateCACert, caKey, publicKey(leafKey)).addChainRequestBody(1)
		reqBytes, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("json.Marshal(req): %v", err)
		}

		leafCert, err := x509.ParseCertificate(req.Chain[0])
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
		ts := uint64(1700000000000)
		entry, err := x509util.EntryFromChain([]*x509.Certificate{leafCert, intermediateCACert}, false, ts)
		if err != nil {
			t.Fatalf("EntryFromChain: %v", err)
		}
		defer x509util.ReturnEntry(entry)

		const leafIdx = uint64(42)
		extBytes := []byte{0, 0, 5, 0, 0, 0, 0, byte(leafIdx)}
		sctInput := *staticct.NewCertificateTimestamp(extBytes, ts, false, entry.Certificate, [32]byte{})
		rawSCT, err := tlstypes.Marshal(sctInput)
		if err != nil {
			t.Fatalf("tlstypes.Marshal(sctInput): %v", err)
		}
		rawSig, err := priv.Sign(nil, rawSCT, nil)
		if err != nil {
			t.Fatalf("priv.Sign: %v", err)
		}
		dsBytes, err := tlstypes.Marshal(rfc6962.DigitallySigned{
			Algorithm: tlstypes.MLDSA44,
			Signature: rawSig,
		})
		if err != nil {
			t.Fatalf("tlstypes.Marshal(ds): %v", err)
		}

		logID := sha256.Sum256(pubDER)
		resp := rfc6962.AddChainResponse{
			SCTVersion: rfc6962.V1,
			ID:         logID[:],
			Timestamp:  ts,
			Extensions: base64.StdEncoding.EncodeToString(extBytes),
			Signature:  dsBytes,
		}
		respBytes, err := json.Marshal(resp)
		if err != nil {
			t.Fatalf("json.Marshal(resp): %v", err)
		}

		verifier, err := newAddChainResponseVerifier(priv.Public())
		if err != nil {
			t.Fatalf("newAddChainResponseVerifier: %v", err)
		}
		gotIdx, gotTS, err := verifier(reqBytes, respBytes)
		if err != nil {
			t.Fatalf("verifier failed: %v", err)
		}
		if gotIdx != leafIdx || gotTS != ts {
			t.Fatalf("got (idx=%d, ts=%d), want (idx=%d, ts=%d)", gotIdx, gotTS, leafIdx, ts)
		}
	})
}
