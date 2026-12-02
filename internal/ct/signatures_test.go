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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"testing"
	"time"

	"github.com/kylelemons/godebug/pretty"
	tfl "github.com/transparency-dev/formats/log"
	tdnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/tesseract/internal/testdata"
	"github.com/transparency-dev/tesseract/internal/types/rfc6962"
	"github.com/transparency-dev/tesseract/internal/types/staticct"
	"github.com/transparency-dev/tesseract/internal/types/tls"
	"github.com/transparency-dev/tesseract/internal/x509util"
	"golang.org/x/mod/sumdb/note"
)

var (
	fixedTime       = time.Date(2017, 9, 7, 12, 15, 23, 0, time.UTC)
	fixedTimeMillis = uint64(fixedTime.UnixNano() / nanosPerMilli)
	demoLogID       = [32]byte{19, 56, 222, 93, 229, 36, 102, 128, 227, 214, 3, 121, 93, 175, 126, 236, 97, 217, 34, 32, 40, 233, 98, 27, 46, 179, 164, 251, 84, 10, 60, 57}
	fakeIndex       = uint8(8)
	fakeExtension   = []byte{0, 0, 5, 0, 0, 0, 0, fakeIndex}
	fakeSignature   = []byte("signed")
)

const (
	defaultSCTTimestamp            uint64 = 1234
	defaultCertifictateString      string = "certificate"
	defaultPrecertIssuerHashString string = "iamapublickeyshatwofivesixdigest"
	defaultPrecertTBSString        string = "tbs"

	// TODO(phboneff): add extension and regenerate data
	defaultCertificateSCTSignatureInputHexString string =
	// version, 1 byte
	"00" +
		// signature type, 1 byte
		"00" +
		// timestamp, 8 bytes
		"00000000000004d2" +
		// entry type, 2 bytes
		"0000" +
		// leaf certificate length, 3 bytes
		"00000b" +
		// leaf certificate, 11 bytes
		"6365727469666963617465" +
		// extensions length, 2 bytes
		"0000" +
		// extensions, 0 bytes
		""

	defaultPrecertSCTSignatureInputHexString string =
	// version, 1 byte
	"00" +
		// signature type, 1 byte
		"00" +
		// timestamp, 8 bytes
		"00000000000004d2" +
		// entry type, 2 bytes
		"0001" +
		// issuer key hash, 32 bytes
		"69616d617075626c69636b657973686174776f66697665736978646967657374" +
		// tbs certificate length, 3 bytes
		"000003" +
		// tbs certificate, 3 bytes
		"746273" +
		// extensions length, 2 bytes
		"0000" +
		// extensions, 0 bytes
		""

	defaultSTHSignedHexString string =
	// version, 1 byte
	"00" +
		// signature type, 1 byte
		"01" +
		// timestamp, 8 bytes
		"0000000000000929" +
		// tree size, 8 bytes
		"0000000000000006" +
		// root hash, 32 bytes
		"696d757374626565786163746c7974686972747974776f62797465736c6f6e67"
)


func defaultCertificate() []byte {
	return []byte(defaultCertifictateString)
}

func defaultCertificateSCTSignatureInput(t *testing.T) []byte {
	t.Helper()
	r, err := hex.DecodeString(defaultCertificateSCTSignatureInputHexString)
	if err != nil {
		t.Fatalf("failed to decode defaultCertificateSCTSignatureInputHexString: %v", err)
	}
	return r
}

func defaultCertificateSCTInput() *rfc6962.CertificateTimestamp {
	return staticct.NewCertificateTimestamp([]byte{}, defaultSCTTimestamp, false, defaultCertificate(), [32]byte{})
}

func defaultPrecertSCTSignatureInput(t *testing.T) []byte {
	t.Helper()
	r, err := hex.DecodeString(defaultPrecertSCTSignatureInputHexString)
	if err != nil {
		t.Fatalf("failed to decode defaultPrecertSCTSignatureInputHexString: %v", err)
	}
	return r
}

func defaultPrecertTBS() []byte {
	return []byte(defaultPrecertTBSString)
}

func defaultPrecertIssuerHash() [32]byte {
	var b [32]byte
	copy(b[:], []byte(defaultPrecertIssuerHashString))
	return b
}

func defaultPrecertSCTInput() *rfc6962.CertificateTimestamp {
	ikh := defaultPrecertIssuerHash()
	return staticct.NewCertificateTimestamp([]byte{}, defaultSCTTimestamp, true, defaultPrecertTBS(), ikh)
}

func defaultSTH() rfc6962.SignedTreeHead {
	var root rfc6962.SHA256Hash
	copy(root[:], "imustbeexactlythirtytwobyteslong")
	return rfc6962.SignedTreeHead{
		TreeSize:       6,
		Timestamp:      2345,
		SHA256RootHash: root,
		TreeHeadSignature: rfc6962.DigitallySigned{
			Algorithm: tls.SignatureAndHashAlgorithm{
				Hash:      tls.SHA256,
				Signature: tls.ECDSA},
			Signature: []byte("tree_signature"),
		},
	}
}

func mustDehex(t *testing.T, h string) []byte {
	t.Helper()
	r, err := hex.DecodeString(h)
	if err != nil {
		t.Fatalf("Failed to decode hex string (%s): %v", h, err)
	}
	return r
}

func TestSerializeV1SCTSignatureInputForCertificateKAT(t *testing.T) {
	serialized, err := tls.Marshal(*defaultCertificateSCTInput())
	if err != nil {
		t.Fatalf("Failed to serialize SCT for signing: %v", err)
	}
	if !bytes.Equal(serialized, defaultCertificateSCTSignatureInput(t)) {
		t.Fatalf("Serialized certificate signature input doesn't match expected answer:\n%v\n%v", serialized, defaultCertificateSCTSignatureInput(t))
	}
}

func TestSerializeV1SCTSignatureInputForPrecertKAT(t *testing.T) {
	serialized, err := tls.Marshal(*defaultPrecertSCTInput())
	if err != nil {
		t.Fatalf("Failed to serialize SCT for signing: %v", err)
	}
	if !bytes.Equal(serialized, defaultPrecertSCTSignatureInput(t)) {
		t.Fatalf("Serialized precertificate signature input doesn't match expected answer:\n%v\n%v", serialized, defaultPrecertSCTSignatureInput(t))
	}
}

func TestSerializeV1STHSignatureKAT(t *testing.T) {
	b, err := serializeSTHSignatureInput(defaultSTH())
	if err != nil {
		t.Fatalf("Failed to serialize defaultSTH: %v", err)
	}
	if !bytes.Equal(b, mustDehex(t, defaultSTHSignedHexString)) {
		t.Fatalf("defaultSTH incorrectly serialized, expected:\n%v\ngot:\n%v", mustDehex(t, defaultSTHSignedHexString), b)
	}
}

func TestBuildV1MerkleTreeLeafForCert(t *testing.T) {
	cert, err := x509util.CertificateFromPEM([]byte(testdata.LeafSignedByFakeIntermediateCertPEM))
	if err != nil {
		t.Fatalf("failed to set up test cert: %v", err)
	}

	sctSigner, err := setupSCTSigner(fakeSignature)
	if err != nil {
		t.Fatalf("could not create signer: %v", err)
	}

	// Use the same cert as the issuer for convenience.
	entry, err := x509util.EntryFromChain([]*x509.Certificate{cert, cert}, false, fixedTimeMillis)
	if err != nil {
		t.Fatalf("buildV1MerkleTreeLeafForCert()=nil,%v; want _,nil", err)
	}
	defer x509util.ReturnEntry(entry)

	var leaf rfc6962.MerkleTreeLeaf
	leafValue := entry.MerkleTreeLeaf(uint64(fakeIndex))
	if rest, err := tls.Unmarshal(leafValue, &leaf); err != nil {
		t.Fatalf("failed to reconstruct MerkleTreeLeaf: %s", err)
	} else if len(rest) > 0 {
		t.Fatalf("extra data (%d bytes) on reconstructing MerkleTreeLeaf", len(rest))
	}
	input, err := staticct.ExtractCertificateTimestampFromLeaf(leafValue)
	if err != nil {
		t.Fatalf("ExtractCertificateTimestampFromLeaf()=nil,%v; want _,nil", err)
	}
	got, err := sctSigner.Sign(input)
	if err != nil {
		t.Fatalf("buildV1SCT()=nil,%v; want _,nil", err)
	}

	expected := rfc6962.SignedCertificateTimestamp{
		SCTVersion: 0,
		LogID:      rfc6962.LogID{KeyID: demoLogID},
		Timestamp:  fixedTimeMillis,
		Extensions: rfc6962.CTExtensions(fakeExtension),
		Signature: rfc6962.DigitallySigned{
			Algorithm: tls.SignatureAndHashAlgorithm{
				Hash:      tls.SHA256,
				Signature: tls.ECDSA},
			Signature: fakeSignature,
		},
	}

	if diff := pretty.Compare(*got, expected); diff != "" {
		t.Fatalf("Mismatched SCT (cert), diff:\n%v", diff)
	}

	// Additional checks that the MerkleTreeLeaf we built is correct
	if got, want := leaf.Version, rfc6962.V1; got != want {
		t.Fatalf("Got a %v leaf, expected a %v leaf", got, want)
	}
	if got, want := leaf.LeafType, rfc6962.TimestampedEntryLeafType; got != want {
		t.Fatalf("Got leaf type %v, expected %v", got, want)
	}
	if got, want := leaf.TimestampedEntry.EntryType, rfc6962.X509LogEntryType; got != want {
		t.Fatalf("Got entry type %v, expected %v", got, want)
	}
	if got, want := leaf.TimestampedEntry.Timestamp, got.Timestamp; got != want {
		t.Fatalf("Entry / sct timestamp mismatch; got %v, expected %v", got, want)
	}
	if got, want := leaf.TimestampedEntry.X509Entry.Data, cert.Raw; !bytes.Equal(got, want) {
		t.Fatalf("Cert bytes mismatch, got %x, expected %x", got, want)
	}
}

func TestSignV1SCTForPrecertificate(t *testing.T) {
	cert, err := x509util.CertificateFromPEM([]byte(testdata.PrecertPEMValid))
	if err != nil {
		t.Fatalf("failed to set up test precert: %v", err)
	}

	sctSigner, err := setupSCTSigner(fakeSignature)
	if err != nil {
		t.Fatalf("could not create signer: %v", err)
	}

	// Use the same cert as the issuer for convenience.
	entry, err := x509util.EntryFromChain([]*x509.Certificate{cert, cert}, true, fixedTimeMillis)
	if err != nil {
		t.Fatalf("buildV1MerkleTreeLeafForCert()=nil,%v; want _,nil", err)
	}
	defer x509util.ReturnEntry(entry)

	var leaf rfc6962.MerkleTreeLeaf
	leafValue := entry.MerkleTreeLeaf(uint64(fakeIndex))
	if rest, err := tls.Unmarshal(leafValue, &leaf); err != nil {
		t.Fatalf("failed to reconstruct MerkleTreeLeaf: %s", err)
	} else if len(rest) > 0 {
		t.Fatalf("extra data (%d bytes) on reconstructing MerkleTreeLeaf", len(rest))
	}
	input, err := staticct.ExtractCertificateTimestampFromLeaf(leafValue)
	if err != nil {
		t.Fatalf("ExtractCertificateTimestampFromLeaf()=nil,%v; want _,nil", err)
	}
	got, err := sctSigner.Sign(input)
	if err != nil {
		t.Fatalf("buildV1SCT()=nil,%v; want _,nil", err)
	}

	expected := rfc6962.SignedCertificateTimestamp{
		SCTVersion: 0,
		LogID:      rfc6962.LogID{KeyID: demoLogID},
		Timestamp:  fixedTimeMillis,
		Extensions: rfc6962.CTExtensions(fakeExtension),
		Signature: rfc6962.DigitallySigned{
			Algorithm: tls.SignatureAndHashAlgorithm{
				Hash:      tls.SHA256,
				Signature: tls.ECDSA},
			Signature: fakeSignature}}

	if diff := pretty.Compare(*got, expected); diff != "" {
		t.Fatalf("Mismatched SCT (precert), diff:\n%v", diff)
	}

	// Additional checks that the MerkleTreeLeaf we built is correct
	if got, want := leaf.Version, rfc6962.V1; got != want {
		t.Fatalf("Got a %v leaf, expected a %v leaf", got, want)
	}
	if got, want := leaf.LeafType, rfc6962.TimestampedEntryLeafType; got != want {
		t.Fatalf("Got leaf type %v, expected %v", got, want)
	}
	if got, want := leaf.TimestampedEntry.EntryType, rfc6962.PrecertLogEntryType; got != want {
		t.Fatalf("Got entry type %v, expected %v", got, want)
	}
	if got, want := got.Timestamp, leaf.TimestampedEntry.Timestamp; got != want {
		t.Fatalf("Entry / sct timestamp mismatch; got %v, expected %v", got, want)
	}
	keyHash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if got, want := keyHash[:], leaf.TimestampedEntry.PrecertEntry.IssuerKeyHash[:]; !bytes.Equal(got, want) {
		t.Fatalf("Issuer key hash bytes mismatch, got %v, expected %v", got, want)
	}
	defangedTBS, _ := x509util.RemoveCTPoison(cert.RawTBSCertificate)
	if got, want := leaf.TimestampedEntry.PrecertEntry.TBSCertificate, defangedTBS; !bytes.Equal(got, want) {
		t.Fatalf("TBS cert mismatch, got %v, expected %v", got, want)
	}
}

func TestGetCTLogID(t *testing.T) {
	block, _ := pem.Decode([]byte(testdata.DemoPublicKey))
	pk, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("unexpected error loading public key: %v", err)
	}

	got, err := getCTLogID(pk)
	if err != nil {
		t.Fatalf("error getting logid: %v", err)
	}

	if want := demoLogID; got != want {
		t.Errorf("logID: \n%v want \n%v", got, want)
	}
}

// Creates a fake signer for use in interaction tests.
// It will always return fakeSig when asked to sign something.
func setupSCTSigner(fakeSig []byte) (*sctSigner, error) {
	block, _ := pem.Decode([]byte(testdata.DemoPublicKey))
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}

	return &sctSigner{testdata.NewSignerWithFixedSig(key, fakeSig)}, nil
}

func TestBuildCp(t *testing.T) {
	// Create a test signer.
	ecdsaSigner, err := loadPEMPrivateKey("../testdata/test_ct_server_ecdsa_private_key.pem")
	if err != nil {
		t.Fatalf("Can't open key: %v", err)
	}

	// Define test data.
	size := uint64(12345)
	hash := []byte("test_hash_value_12345678901234567890")

	// Build the checkpoint which is in the RFC6962NoteSignature format.
	checkpoint, err := buildCp(ecdsaSigner, size, fixedTimeMillis, hash)
	if err != nil {
		t.Errorf("buildCp failed: %v", err)
	}

	// Verify whether the checkpoint is empty.
	if len(checkpoint) == 0 {
		t.Errorf("buildCp returned an empty checkpoint")
	}

	// Verify that the checkpoint can be parsed.
	var sig rfc6962NoteSignature
	_, err = tls.Unmarshal(checkpoint, &sig)
	if err != nil {
		t.Errorf("failed to unmarshal checkpoint: %v", err)
	}
	// Verify the timestamp in the note signature.
	if sig.Timestamp != fixedTimeMillis {
		t.Errorf("buildCp returned wrong timestamp, got %d, want %d", sig.Timestamp, fixedTimeMillis)
	}

	// Verify the signature using the public key.
	sth := rfc6962.SignedTreeHead{
		Version:   rfc6962.V1,
		TreeSize:  size,
		Timestamp: fixedTimeMillis,
	}
	copy(sth.SHA256RootHash[:], hash)

	sthBytes, err := serializeSTHSignatureInput(sth)
	if err != nil {
		t.Fatalf("serializeSTHSignatureInput(): %v", err)
	}

	h := sha256.Sum256(sthBytes)
	valid := ecdsa.VerifyASN1(ecdsaSigner.Public().(*ecdsa.PublicKey), h[:], sig.Signature.Signature)
	if !valid {
		t.Errorf("buildCp returned an invalid signature")
	}
}

func TestSignV1SCTMLDSA44(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	wantLogID, err := getCTLogID(priv.Public())
	if err != nil {
		t.Fatalf("getCTLogID: %v", err)
	}
	signer := &sctSigner{signer: priv}

	for _, tc := range []struct {
		name  string
		input *rfc6962.CertificateTimestamp
	}{
		{name: "certificate", input: defaultCertificateSCTInput()},
		{name: "precertificate", input: defaultPrecertSCTInput()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := signer.Sign(*tc.input)
			if err != nil {
				t.Fatalf("Sign(): %v", err)
			}
			if got.SCTVersion != rfc6962.V1 {
				t.Errorf("SCTVersion = %v, want %v", got.SCTVersion, rfc6962.V1)
			}
			if got.LogID.KeyID != wantLogID {
				t.Errorf("LogID = %x, want %x", got.LogID.KeyID, wantLogID)
			}
			if got.Signature.Algorithm != tls.MLDSA44 {
				t.Fatalf("Signature.Algorithm = %v, want %v", got.Signature.Algorithm, tls.MLDSA44)
			}

			// Verify wire bytes start with TLS SignatureScheme 0x0904.
			dsWire, err := tls.Marshal(got.Signature)
			if err != nil {
				t.Fatalf("tls.Marshal(Signature): %v", err)
			}
			if len(dsWire) < 4 || dsWire[0] != 0x09 || dsWire[1] != 0x04 {
				t.Fatalf("DigitallySigned wire prefix = %x, want 0904", dsWire[:min(len(dsWire), 4)])
			}

			rawInput, err := tls.Marshal(*tc.input)
			if err != nil {
				t.Fatalf("tls.Marshal(input): %v", err)
			}
			if err := mldsa.Verify(priv.PublicKey(), rawInput, got.Signature.Signature, nil); err != nil {
				t.Fatalf("mldsa.Verify over raw CertificateTimestamp failed: %v", err)
			}
			if err := VerifyDigitallySigned(priv.Public(), rawInput, got.Signature); err != nil {
				t.Fatalf("VerifyDigitallySigned failed: %v", err)
			}

			// Ensure signature is pure ML-DSA over raw bytes, NOT SHA-256 pre-hashed.
			digest := sha256.Sum256(rawInput)
			if err := mldsa.Verify(priv.PublicKey(), digest[:], got.Signature.Signature, nil); err == nil {
				t.Error("mldsa.Verify unexpectedly succeeded on SHA-256 digest instead of raw bytes")
			}
		})
	}
}

func TestBuildCpMLDSA44(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}

	size := uint64(12345)
	hash := sha256.Sum256([]byte("test_hash_value"))

	checkpointSig, err := buildCp(priv, size, fixedTimeMillis, hash[:])
	if err != nil {
		t.Fatalf("buildCp failed: %v", err)
	}

	var sig rfc6962NoteSignature
	rest, err := tls.Unmarshal(checkpointSig, &sig)
	if err != nil {
		t.Fatalf("failed to unmarshal checkpoint sig: %v", err)
	}
	if len(rest) != 0 {
		t.Fatalf("unexpected trailing bytes: %d", len(rest))
	}
	if sig.Timestamp != fixedTimeMillis {
		t.Errorf("timestamp = %d, want %d", sig.Timestamp, fixedTimeMillis)
	}
	if sig.Signature.Algorithm != tls.MLDSA44 {
		t.Fatalf("algorithm = %v, want %v", sig.Signature.Algorithm, tls.MLDSA44)
	}

	sth := rfc6962.SignedTreeHead{
		Version:        rfc6962.V1,
		TreeSize:       size,
		Timestamp:      fixedTimeMillis,
		SHA256RootHash: hash,
	}
	sthBytes, err := serializeSTHSignatureInput(sth)
	if err != nil {
		t.Fatalf("serializeSTHSignatureInput: %v", err)
	}
	if err := mldsa.Verify(priv.PublicKey(), sthBytes, sig.Signature.Signature, nil); err != nil {
		t.Fatalf("mldsa.Verify over TreeHeadSignature failed: %v", err)
	}
}

func TestNewCpSignerAndVerifier(t *testing.T) {
	ecdsaSigner, err := loadPEMPrivateKey("../testdata/test_ct_server_ecdsa_private_key.pem")
	if err != nil {
		t.Fatalf("loadPEMPrivateKey: %v", err)
	}
	mldsaSigner, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	otherMLDSA, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(other): %v", err)
	}

	origin := "example.com/test-log"
	hash := sha256.Sum256([]byte("root"))
	cpText := string(tfl.Checkpoint{
		Origin: origin,
		Size:   42,
		Hash:   hash[:],
	}.Marshal())

	for _, tc := range []struct {
		name           string
		signer         crypto.Signer
		crossCheckNote bool
	}{
		{name: "ECDSA", signer: ecdsaSigner, crossCheckNote: true},
		{name: "ML-DSA-44", signer: mldsaSigner, crossCheckNote: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cpS, err := NewCpSigner(tc.signer, origin, NewFixedTimeSource(fixedTime))
			if err != nil {
				t.Fatalf("NewCpSigner: %v", err)
			}
			cpV, err := NewCpVerifier(tc.signer.Public(), origin)
			if err != nil {
				t.Fatalf("NewCpVerifier: %v", err)
			}

			signed, err := note.Sign(&note.Note{Text: cpText}, cpS)
			if err != nil {
				t.Fatalf("note.Sign: %v", err)
			}
			n, err := note.Open(signed, note.VerifierList(cpV))
			if err != nil {
				t.Fatalf("note.Open(cpV): %v", err)
			}
			if len(n.Sigs) != 1 {
				t.Fatalf("len(n.Sigs) = %d, want 1", len(n.Sigs))
			}

			if tc.crossCheckNote {
				vkey, err := tdnote.RFC6962VerifierString(origin, tc.signer.Public())
				if err != nil {
					t.Fatalf("RFC6962VerifierString: %v", err)
				}
				tdV, err := tdnote.NewVerifier(vkey)
				if err != nil {
					t.Fatalf("tdnote.NewVerifier: %v", err)
				}
				if _, err := note.Open(signed, note.VerifierList(tdV)); err != nil {
					t.Fatalf("note.Open(tdnote): %v", err)
				}
			}

			// Tampered checkpoint body must fail verification.
			tampered := bytes.Replace(signed, []byte("\n42\n"), []byte("\n43\n"), 1)
			if _, err := note.Open(tampered, note.VerifierList(cpV)); err == nil {
				t.Error("note.Open succeeded on tampered checkpoint, want error")
			}

			// Wrong verifier key must fail verification.
			wrongV, err := NewCpVerifier(otherMLDSA.Public(), origin)
			if err != nil {
				t.Fatalf("NewCpVerifier(wrong): %v", err)
			}
			if _, err := note.Open(signed, note.VerifierList(wrongV)); err == nil {
				t.Error("note.Open succeeded with wrong key, want error")
			}
		})
	}
}
