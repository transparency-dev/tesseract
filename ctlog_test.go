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

package tesseract

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tesseract/internal/ccadb"
	"github.com/transparency-dev/tesseract/internal/testdata"
	"github.com/transparency-dev/tesseract/storage"
	"golang.org/x/mod/sumdb/note"
)

func TestParseFingerprints(t *testing.T) {
	tests := []struct {
		name    string
		fps     []string
		want    [][sha256.Size]byte
		wantErr string
	}{
		{
			name: "valid-empty",
			fps:  []string{},
		},
		{
			name: "valid-fingerprint",
			fps:  []string{"0102030405060708090a0B0c0D0e0f101112131415161718191a1b1c1d1e1f20"},
			want: [][sha256.Size]byte{{
				0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
				0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
				0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
				0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
			}},
		},
		{
			name: "deduplicates-fingerprints",
			fps: []string{
				"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
				"0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20",
				strings.Repeat("ff", sha256.Size),
				"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
			},
			want: [][sha256.Size]byte{
				{
					0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
					0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
					0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
					0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
				},
				{
					0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
					0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
					0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
					0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
				},
			},
		},
		{
			name:    "invalid-hex",
			fps:     []string{"not-hex"},
			wantErr: "invalid",
		},
		{
			name:    "too-short",
			fps:     []string{"001122"},
			wantErr: "length",
		},
		{
			name:    "too-long",
			fps:     []string{strings.Repeat("00", sha256.Size+1)},
			wantErr: "length",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseFingerprints(tt.fps)
			if len(tt.wantErr) == 0 {
				if err != nil {
					t.Errorf("parseFingerprints() err=%v, want nil", err)
				}
				if !slices.Equal(got, tt.want) {
					t.Errorf("parseFingerprints() = %x, want %x", got, tt.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("parseFingerprints(%v) expected error, got nil", tt.fps)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("parseFingerprints(%v) err=%v, want err containing %q", tt.fps, err, tt.wantErr)
			}
		})
	}
}

func TestNewCertValidationOpts(t *testing.T) {
	t100 := time.Unix(100, 0)
	t200 := time.Unix(200, 0)

	for _, tc := range []struct {
		desc    string
		wantErr string
		cvCfg   ChainValidationConfig
	}{
		{
			desc:    "empty-rootsPemFile",
			wantErr: "empty rootsPemFile",
		},
		{
			desc:    "missing-root-cert",
			wantErr: "failed to read trusted roots",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/bogus.cert",
			},
		},
		{
			desc:    "rejecting-all",
			wantErr: "configuration would reject all certificates",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:    "./internal/testdata/fake-ca.cert",
				RejectExpired:   true,
				RejectUnexpired: true},
		},
		{
			desc:    "unknown-ext-key-usage-1",
			wantErr: "unknown extended key usage",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
				ExtKeyUsages: "wrong_usage"},
		},
		{
			desc:    "unsupported-ext-key-usage",
			wantErr: "unknown extended key usage",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
				ExtKeyUsages: "ClientAuth",
			},
		},
		{
			desc:    "unsupported-ext-key-usage-any",
			wantErr: "unknown extended key usage",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
				ExtKeyUsages: "Any",
			},
		},
		{
			desc:    "limit-before-start",
			wantErr: "before start",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:  "./internal/testdata/fake-ca.cert",
				NotAfterStart: &t200,
				NotAfterLimit: &t100,
			},
		},
		{
			desc: "ok",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
			},
		},
		{
			desc: "ok-ext-key-usages",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
				ExtKeyUsages: "ServerAuth",
			},
		},
		{
			desc: "ok-ext-key-usages-bimi",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
				ExtKeyUsages: "BrandIndicatorForMessageIdentification",
			},
		},
		{
			desc:    "multiple-ext-key-usages",
			wantErr: "unknown extended key usage",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
				ExtKeyUsages: "ServerAuth,ClientAuth",
			},
		},
		{
			desc: "ok-start-timestamp",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:  "./internal/testdata/fake-ca.cert",
				NotAfterStart: &t100,
			},
		},
		{
			desc: "ok-limit-timestamp",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:  "./internal/testdata/fake-ca.cert",
				NotAfterStart: &t200,
			},
		},
		{
			desc: "ok-range-timestamp",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:  "./internal/testdata/fake-ca.cert",
				NotAfterStart: &t100,
				NotAfterLimit: &t200,
			},
		},
		{
			desc:    "invalid-blocked-spkis",
			wantErr: "failed to parse blocked SPKIs",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
				BlockedSPKIs: []string{"invalid-hex"},
			},
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			vc, err := newChainValidator(t.Context(), tc.cvCfg)
			if len(tc.wantErr) == 0 && err != nil {
				t.Errorf("ValidateLogConfig()=%v, want nil", err)
			}
			if len(tc.wantErr) > 0 && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("ValidateLogConfig()=%v, want err containing %q", err, tc.wantErr)
			}
			if err == nil && vc == nil {
				t.Error("err and ValidatedLogConfig are both nil")
			}
		})
	}
}

type ccadbRsp struct {
	code int
	crts []string
}

func newCCADBTestServer(t *testing.T, rsps []ccadbRsp) *httptest.Server {
	t.Helper()

	if len(rsps) == 0 {
		rsps = append(rsps, ccadbRsp{code: 404})
	}
	i := 0
	next := func() ccadbRsp {
		idx := min(i, len(rsps)-1)
		i++
		return rsps[idx]
	}

	return httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rsp := next()
		w.WriteHeader(rsp.code)
		if rsp.code != 200 {
			return
		}

		cw := csv.NewWriter(w)
		records := [][]string{
			{ccadb.ColIssuer, ccadb.ColSHA, ccadb.ColSubject, ccadb.ColPEM, ccadb.ColUseCase},
		}
		for _, c := range rsp.crts {
			cert := parsePEM(t, c)
			records = append(records, []string{cert.Issuer.String(), "dum", cert.Subject.String(), c, ccadb.UseCaseServerAuth})
		}

		for _, record := range records {
			if err := cw.Write(record); err != nil {
				t.Fatalf("error writing record to csv: %v", err)
			}
		}
		cw.Flush()
	}))
}

func TestNewChainValidatorRootsRemoteFetch(t *testing.T) {
	fetchInterval := 20 * time.Millisecond

	for _, tc := range []struct {
		desc       string
		cvCfg      ChainValidationConfig
		rsps       []ccadbRsp
		rsps2      []ccadbRsp
		wantNRoots int
	}{
		{
			desc: "ok-no-remote",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
			},
			wantNRoots: 1,
		},
		{
			desc: "404",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/fake-ca.cert",
				RootsRemoteFetchInterval: fetchInterval,
			},
			rsps: []ccadbRsp{
				{
					code: 404,
				},
			},
			wantNRoots: 1,
		},
		{
			desc: "404-then-200-new-root",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/fake-ca.cert",
				RootsRemoteFetchInterval: fetchInterval,
			},
			rsps: []ccadbRsp{
				{
					code: 404,
				},
				{
					code: 404,
				},
				{
					code: 200,
					crts: []string{
						testdata.CACertPEM,
					},
				},
			},
			wantNRoots: 2,
		},
		{
			desc: "new-root-on-start",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/fake-ca.cert",
				RootsRemoteFetchInterval: fetchInterval,
			},
			rsps: []ccadbRsp{
				{
					code: 200,
					crts: []string{
						testdata.CACertPEM,
					},
				},
			},
			wantNRoots: 2,
		},
		{
			desc: "no-new-root",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/fake-ca.cert",
				RootsRemoteFetchInterval: fetchInterval,
			},
			rsps: []ccadbRsp{
				{
					code: 200,
					crts: []string{
						testdata.FakeRootCACertPEM,
					},
				},
			},
			wantNRoots: 1,
		},
		{
			desc: "root-removed",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/fake-ca.cert",
				RootsRemoteFetchInterval: fetchInterval,
			},
			rsps: []ccadbRsp{
				{
					code: 200,
					crts: []string{
						testdata.CACertPEM,
						testdata.FakeRootCACertPEM,
					},
				},
				{
					code: 200,
					crts: []string{
						testdata.FakeRootCACertPEM,
					},
				},
			},
			wantNRoots: 2,
		},
		{
			desc: "two-remote-endpoints",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/fake-ca.cert",
				RootsRemoteFetchInterval: fetchInterval,
			},
			rsps: []ccadbRsp{
				{
					code: 200,
					crts: []string{
						testdata.CACertPEM,
					},
				},
			},
			rsps2: []ccadbRsp{
				{
					code: 200,
					crts: []string{
						testdata.CACertPEM,     // Same root, shouldn't duplicate
						testdata.FakeCACertPEM, // New root.
					},
				},
			},
			wantNRoots: 3, // one from file, one from server 1, one from server 2
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			ts := newCCADBTestServer(t, tc.rsps)
			ts.Start()
			defer ts.Close()
			urls := []string{ts.URL}
			if len(tc.rsps2) > 0 {
				ts2 := newCCADBTestServer(t, tc.rsps2)
				ts2.Start()
				defer ts2.Close()
				urls = append(urls, ts2.URL)
			}
			tc.cvCfg.RootsRemoteFetchURLs = urls
			cv, err := newChainValidator(t.Context(), tc.cvCfg)
			if err == nil && cv == nil {
				t.Error("err and ValidatedLogConfig are both nil")
			}
			time.Sleep(10 * fetchInterval)
			if got := len(cv.Roots()); got != tc.wantNRoots {
				t.Errorf("ChainValidator has %d roots, want %d", got, tc.wantNRoots)
			}

		})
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

type memoryRootsStorage struct {
	mu sync.RWMutex
	m  map[string][]byte
}

func (m *memoryRootsStorage) AddIfNotExist(ctx context.Context, kvs []storage.KV) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, kv := range kvs {
		m.m[string(kv.K)] = kv.V
	}
	return nil
}

func (m *memoryRootsStorage) LoadAll(ctx context.Context) ([]storage.KV, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	kvs := make([]storage.KV, 0, len(m.m))
	for k, v := range m.m {
		kvs = append(kvs, storage.KV{K: []byte(k), V: v})
	}
	return kvs, nil
}

func TestNewChainValidatorRootsBackupAndBlocking(t *testing.T) {
	fetchInterval := 20 * time.Millisecond
	fakeRoot := parsePEM(t, testdata.FakeRootCACertPEM)
	fakeRootSHA256 := sha256.Sum256(fakeRoot.Raw)
	fakeRootFingerprint := hex.EncodeToString(fakeRootSHA256[:])
	fakeRootSPKISHA256 := sha256.Sum256(fakeRoot.RawSubjectPublicKeyInfo)
	fakeRootSPKIFingerprint := hex.EncodeToString(fakeRootSPKISHA256[:])
	fakeRootChain := [][]byte{
		parsePEM(t, testdata.LeafCertPEM).Raw,
		parsePEM(t, testdata.FakeIntermediateWithPolicyConstraintsCertPEM).Raw,
	}

	caRoot := parsePEM(t, testdata.CACertPEM)
	caRootSHA256 := sha256.Sum256(caRoot.Raw)
	caRootFingerprint := hex.EncodeToString(caRootSHA256[:])
	caRootSPKISHA256 := sha256.Sum256(caRoot.RawSubjectPublicKeyInfo)
	caRootSPKIFingerprint := hex.EncodeToString(caRootSPKISHA256[:])
	caRootChain := [][]byte{
		parsePEM(t, testdata.PrecertPEMValid).Raw,
	}

	for _, tc := range []struct {
		desc              string
		cvCfg             ChainValidationConfig
		rsps              []ccadbRsp
		backupRoots       []storage.KV
		wantNRoots        int
		wantRootsFP       []string // Fingerprints we expect to be present
		wantBackupRootsFP []string // Fingerprints we expect to be present
		wantFakeRootValid bool
		wantCARootValid   bool
	}{
		{
			desc: "block-local-root",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert", // Contains FakeRootCACertPEM
				BlockedSPKIs: []string{fakeRootSPKIFingerprint},
			},
			wantNRoots:        0,
			wantRootsFP:       nil,
			wantBackupRootsFP: nil,
			wantFakeRootValid: false,
			wantCARootValid:   false,
		},
		{
			desc: "block-remote-root",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/fake-ca.cert",
				RootsRemoteFetchInterval: fetchInterval,
				BlockedSPKIs:             []string{caRootSPKIFingerprint}, // Block the remote one, accept local
			},
			rsps: []ccadbRsp{
				{
					code: 200,
					crts: []string{
						testdata.CACertPEM, // This is the remote one
					},
				},
			},
			wantNRoots:        1,
			wantRootsFP:       []string{fakeRootFingerprint},
			wantBackupRootsFP: []string{caRootFingerprint}, // remote roots are always backed up
			wantFakeRootValid: true,
			wantCARootValid:   false,
		},
		{
			desc: "block-both-roots",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/fake-ca.cert",
				RootsRemoteFetchInterval: fetchInterval,
				BlockedSPKIs:             []string{fakeRootSPKIFingerprint, caRootSPKIFingerprint},
			},
			rsps: []ccadbRsp{
				{
					code: 200,
					crts: []string{
						testdata.CACertPEM,
					},
				},
			},
			wantNRoots:        0,
			wantRootsFP:       nil,
			wantBackupRootsFP: []string{caRootFingerprint}, // remote roots are always backed up
			wantFakeRootValid: false,
			wantCARootValid:   false,
		},
		{
			desc: "block-backup-root",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/test_root_ca_cert.pem",
				RootsRemoteFetchInterval: fetchInterval,
				BlockedSPKIs:             []string{fakeRootSPKIFingerprint},
			},
			backupRoots: []storage.KV{
				{
					K: []byte(fakeRootFingerprint),
					V: []byte(testdata.FakeRootCACertPEM),
				},
			},
			wantNRoots:        1,
			wantRootsFP:       []string{caRootFingerprint},
			wantBackupRootsFP: []string{fakeRootFingerprint},
			wantFakeRootValid: false,
			wantCARootValid:   true,
		},
		{
			desc: "allow-backup-root",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/test_root_ca_cert.pem",
				RootsRemoteFetchInterval: fetchInterval,
			},
			backupRoots: []storage.KV{
				{
					K: []byte(fakeRootFingerprint),
					V: []byte(testdata.FakeRootCACertPEM),
				},
			},
			wantNRoots:        2,
			wantRootsFP:       []string{caRootFingerprint, fakeRootFingerprint},
			wantBackupRootsFP: []string{fakeRootFingerprint},
			wantFakeRootValid: true,
			wantCARootValid:   true,
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			ts := newCCADBTestServer(t, tc.rsps)
			ts.Start()
			defer ts.Close()
			tc.cvCfg.RootsRemoteFetchURLs = []string{ts.URL}
			tc.cvCfg.RootsRemoteFetchBackup = &memoryRootsStorage{m: make(map[string][]byte)}
			if err := tc.cvCfg.RootsRemoteFetchBackup.AddIfNotExist(t.Context(), tc.backupRoots); err != nil {
				t.Fatalf("Can't initialize root backup storage: %v", err)
			}
			cv, err := newChainValidator(t.Context(), tc.cvCfg)
			if err != nil {
				t.Fatalf("newChainValidator()=%v", err)
			}
			time.Sleep(10 * fetchInterval)

			roots := cv.Roots()
			if got := len(roots); got != tc.wantNRoots {
				t.Errorf("ChainValidator has %d roots, want %d", got, tc.wantNRoots)
			}
			// Verify presence of expected roots
			for _, wantFP := range tc.wantRootsFP {
				found := false
				for _, r := range roots {
					sha := sha256.Sum256(r)
					if hex.EncodeToString(sha[:]) == wantFP {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("ChainValidator missing root with fingerprint %s", wantFP)
				}
			}
			// Verify presence of expected backed up roots
			gotBackupRoots, err := tc.cvCfg.RootsRemoteFetchBackup.LoadAll(t.Context())
			if err != nil {
				t.Fatalf("Couldn't read backed up roots: %v", err)
			}
			gotBackupRootsByFP := make(map[string][]byte)
			for _, root := range gotBackupRoots {
				gotBackupRootsByFP[string(root.K)] = root.V
			}
			for _, wantFP := range tc.wantBackupRootsFP {
				if _, exists := gotBackupRootsByFP[wantFP]; !exists {
					t.Errorf("Backed up roots missing root with fingerprint %s", wantFP)
					continue
				}
				delete(gotBackupRootsByFP, wantFP)
			}
			if len(gotBackupRootsByFP) > 0 {
				extra := slices.Collect(maps.Keys(gotBackupRootsByFP))
				t.Errorf("Backed up roots contains unexpected roots: %v", strings.Join(extra, ", "))
			}

			_, err = cv.Validate(fakeRootChain, false)
			if (err == nil) != tc.wantFakeRootValid {
				t.Errorf("Validate(fakeRootChain) err=%v, wantValid=%t", err, tc.wantFakeRootValid)
			}
			_, err = cv.Validate(caRootChain, true)
			if (err == nil) != tc.wantCARootValid {
				t.Errorf("Validate(caRootChain) err=%v, wantValid=%t", err, tc.wantCARootValid)
			}
		})
	}
}

type fakeLogReader struct {
	tessera.LogReader
}

func (fakeLogReader) ReadCheckpoint(context.Context) ([]byte, error) {
	return nil, os.ErrNotExist
}

func TestNewLogHandlerShutdown(t *testing.T) {
	errDrain := errors.New("drain failed")

	for _, tc := range []struct {
		name       string
		noShutdown bool
		drainErr   error
	}{
		{name: "drain succeeds"},
		{name: "drain fails", drainErr: errDrain},
		{name: "storage without shutdown", noShutdown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("ecdsa.GenerateKey(): %v", err)
			}

			var (
				backgroundCtx context.Context
				drained       bool
			)
			cs := func(ctx context.Context, _ note.Signer) (*storage.CTStorage, error) {
				backgroundCtx = ctx
				opts := &storage.CTStorageOptions{Reader: fakeLogReader{}}
				if !tc.noShutdown {
					opts.Shutdown = func(context.Context) error {
						if err := ctx.Err(); err != nil {
							t.Errorf("background tasks stopped before the storage was drained: %v", err)
						}
						drained = true
						return tc.drainErr
					}
				}
				return storage.NewCTStorage(ctx, opts)
			}

			cfg := ChainValidationConfig{RootsPEMFile: "./internal/testdata/fake-ca.cert"}
			h, err := NewLogHandler(t.Context(), "example.com/log", signer, cfg, cs, time.Second, false, "example.com/log", LogHandlerOpts{})
			if err != nil {
				t.Fatalf("NewLogHandler(): %v", err)
			}

			if err := h.Shutdown(t.Context()); !errors.Is(err, tc.drainErr) {
				t.Errorf("Shutdown() = %v, want %v", err, tc.drainErr)
			}
			if want := !tc.noShutdown; drained != want {
				t.Errorf("storage drained = %t, want %t", drained, want)
			}
			if backgroundCtx.Err() == nil {
				t.Error("background tasks still running after Shutdown()")
			}
		})
	}
}

func startTestServer(t *testing.T, h http.Handler) (*http.Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv, "http://" + ln.Addr().String()
}

func TestGracefulShutdownOrder(t *testing.T) {
	var (
		inHandler       = make(chan struct{})
		shutdownStarted = make(chan struct{})
		handlerDone     = make(chan struct{})
		reqDone         = make(chan error, 1)
		logCalled       bool
	)

	srv, url := startTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defer close(handlerDone)
		close(inHandler)
		<-shutdownStarted
		w.WriteHeader(http.StatusOK)
	}))
	srv.RegisterOnShutdown(func() { close(shutdownStarted) })

	go func() {
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
		}
		reqDone <- err
	}()
	<-inHandler

	GracefulShutdown(t.Context(), time.Second, srv, &LogHandler{cancel: func() {}, shutdown: func(ctx context.Context) error {
		logCalled = true
		if err := ctx.Err(); err != nil {
			t.Errorf("log shutdown received expired ctx: %v", err)
		}
		select {
		case <-handlerDone:
		default:
			t.Error("log shutdown ran before HTTP handler finished")
		}
		return nil
	}})

	if err := <-reqDone; err != nil {
		t.Fatalf("in-flight HTTP request failed: %v", err)
	}
	if !logCalled {
		t.Error("log shutdown was not called")
	}
}

func TestGracefulShutdownHTTPTimeoutReservesLogBudget(t *testing.T) {
	var (
		inHandler   = make(chan struct{})
		handlerDone = make(chan struct{})
		reqDone     = make(chan struct{})
		logCalled   bool
	)

	srv, url := startTestServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		close(inHandler)
		<-r.Context().Done()
	}))

	go func() {
		defer close(reqDone)
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-inHandler

	GracefulShutdown(t.Context(), 400*time.Millisecond, srv, &LogHandler{cancel: func() {}, shutdown: func(ctx context.Context) error {
		logCalled = true
		if err := ctx.Err(); err != nil {
			t.Errorf("log shutdown received already-expired ctx after HTTP timeout: %v", err)
		}
		<-handlerDone
		<-ctx.Done()
		return ctx.Err()
	}})
	<-reqDone

	if !logCalled {
		t.Error("log shutdown was not called")
	}
}
