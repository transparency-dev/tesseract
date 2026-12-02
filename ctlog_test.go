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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tfl "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/tessera"
	tposix "github.com/transparency-dev/tessera/storage/posix"
	"github.com/transparency-dev/tesseract/internal/ccadb"
	"github.com/transparency-dev/tesseract/internal/ct"
	"github.com/transparency-dev/tesseract/internal/signer"
	"github.com/transparency-dev/tesseract/internal/testdata"
	"github.com/transparency-dev/tesseract/internal/types/rfc6962"
	"github.com/transparency-dev/tesseract/internal/types/staticct"
	tlstypes "github.com/transparency-dev/tesseract/internal/types/tls"
	"github.com/transparency-dev/tesseract/internal/x509util"
	"github.com/transparency-dev/tesseract/storage"
	"github.com/transparency-dev/tesseract/storage/posix"
	"golang.org/x/mod/sumdb/note"
)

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
			desc:    "unknown-ext-key-usage-2",
			wantErr: "unknown extended key usage",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
				ExtKeyUsages: "ClientAuth,ServerAuth,TimeStomping",
			},
		},
		{
			desc:    "unknown-ext-key-usage-3",
			wantErr: "unknown extended key usage",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
				ExtKeyUsages: "Any ",
			},
		},
		{
			desc:    "unknown-reject-ext",
			wantErr: "failed to parse RejectExtensions",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:     "./internal/testdata/fake-ca.cert",
				RejectExtensions: "1.2.3.4,one.banana.two.bananas",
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
				ExtKeyUsages: "ServerAuth,ClientAuth,OCSPSigning",
			},
		},
		{
			desc: "ok-reject-ext",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:     "./internal/testdata/fake-ca.cert",
				RejectExtensions: "1.2.3.4,5.6.7.8",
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
			desc:    "invalid-reject-roots",
			wantErr: "failed to create roots pool",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert",
				RejectRoots:  []string{"invalid-hex"},
			},
		},
		{
			desc:    "invalid-reject-intermediates",
			wantErr: "failed to validate rejected intermediates",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:        "./internal/testdata/fake-ca.cert",
				RejectIntermediates: []string{"invalid-hex"},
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

func TestNewChainValidatorRootsFiltering(t *testing.T) {
	fetchInterval := 20 * time.Millisecond
	fakeRoot := parsePEM(t, testdata.FakeRootCACertPEM)
	fakeRootDER := fakeRoot.Raw
	fakeRootSHA256 := sha256.Sum256(fakeRootDER)
	fakeRootFingerprint := hex.EncodeToString(fakeRootSHA256[:])

	caRoot := parsePEM(t, testdata.CACertPEM)
	caRootDER := caRoot.Raw
	caRootSHA256 := sha256.Sum256(caRootDER)
	caRootFingerprint := hex.EncodeToString(caRootSHA256[:])

	for _, tc := range []struct {
		desc              string
		cvCfg             ChainValidationConfig
		rsps              []ccadbRsp
		backupRoots       []storage.KV
		wantNRoots        int
		wantRootsFP       []string // Fingerprints we expect to be present
		wantBackupRootsFP []string // Fingerprints we expect to be present
	}{
		{
			desc: "reject-local-root",
			cvCfg: ChainValidationConfig{
				RootsPEMFile: "./internal/testdata/fake-ca.cert", // Contains FakeRootCACertPEM
				RejectRoots:  []string{fakeRootFingerprint},
			},
			wantNRoots:        0,
			wantRootsFP:       nil,
			wantBackupRootsFP: nil,
		},
		{
			desc: "reject-remote-root",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/fake-ca.cert",
				RootsRemoteFetchInterval: fetchInterval,
				RejectRoots:              []string{caRootFingerprint}, // Reject the remote one, accept local
			},
			rsps: []ccadbRsp{
				{
					code: 200,
					crts: []string{
						testdata.CACertPEM, // This is the remote one
					},
				},
			},
			wantNRoots:        1, // Only local FakeRootCACertPEM
			wantRootsFP:       []string{fakeRootFingerprint},
			wantBackupRootsFP: []string{caRootFingerprint}, // remote roots are always backed up
		},
		{
			desc: "reject-both-roots",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/fake-ca.cert",
				RootsRemoteFetchInterval: fetchInterval,
				RejectRoots:              []string{fakeRootFingerprint, caRootFingerprint},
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
			wantRootsFP:       []string{},
			wantBackupRootsFP: []string{caRootFingerprint}, // remote roots are always backed up
		},
		{
			desc: "reject-backup-root",
			cvCfg: ChainValidationConfig{
				RootsPEMFile:             "./internal/testdata/test_root_ca_cert.pem", // Just to satisfy non-empty check
				RootsRemoteFetchInterval: fetchInterval,
				RejectRoots:              []string{fakeRootFingerprint},
			},
			backupRoots: []storage.KV{
				{
					K: []byte(fakeRootFingerprint),
					V: []byte(testdata.FakeRootCACertPEM),
				},
			},
			wantNRoots:        1,                             // Only CACertPEM from file
			wantRootsFP:       []string{caRootFingerprint},   // CACertPEM fingerprint
			wantBackupRootsFP: []string{fakeRootFingerprint}, // remote roots are always backed up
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
					sha := sha256.Sum256(r.Raw)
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

func TestMLDSA44EndToEnd(t *testing.T) {
	ctx := t.Context()
	origin := "example.com/mldsa44-log"

	rawKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(rawKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	logSigner, err := signer.NewFromPrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("signer.NewFromPrivateKeyPEM: %v", err)
	}

	storageDir := t.TempDir()
	cs := func(ctx context.Context, cpSigner note.Signer) (*storage.CTStorage, error) {
		driver, err := tposix.New(ctx, tposix.Config{Path: storageDir})
		if err != nil {
			return nil, err
		}
		opts := tessera.NewAppendOptions().
			WithCheckpointSigner(cpSigner).
			WithCTLayout().
			WithCheckpointInterval(100*time.Millisecond).
			WithBatching(1, 10*time.Millisecond)
		appender, shutdown, reader, err := tessera.NewAppender(ctx, driver, opts)
		if err != nil {
			return nil, err
		}
		issuerStorage, err := posix.NewIssuerStorage(ctx, storageDir)
		if err != nil {
			return nil, err
		}
		return storage.NewCTStorage(ctx, &storage.CTStorageOptions{
			Appender:            appender,
			Shutdown:            shutdown,
			Reader:              reader,
			IssuerStorage:       issuerStorage,
			AwaiterPollInterval: 20 * time.Millisecond,
			EnablePubAwaiter:    true,
		})
	}

	cfg := ChainValidationConfig{
		RootsPEMFile: "./internal/testdata/test_root_ca_cert.pem",
	}
	h, err := NewLogHandler(ctx, origin, logSigner, cfg, cs, 5*time.Second, false, "/mldsa44-log", LogHandlerOpts{
		DedupRL:           -1,
		MaxCertChainBytes: 512 << 10,
	})
	if err != nil {
		t.Fatalf("NewLogHandler: %v", err)
	}
	t.Cleanup(func() {
		if err := h.Shutdown(context.Background()); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	})

	leafPEM, err := os.ReadFile("./internal/testdata/test_leaf_cert_signed_by_root.pem")
	if err != nil {
		t.Fatalf("ReadFile(leaf): %v", err)
	}
	rootPEM, err := os.ReadFile("./internal/testdata/test_root_ca_cert.pem")
	if err != nil {
		t.Fatalf("ReadFile(root): %v", err)
	}
	leafCert, err := x509util.CertificateFromPEM(leafPEM)
	if err != nil {
		t.Fatalf("CertificateFromPEM(leaf): %v", err)
	}
	rootCert, err := x509util.CertificateFromPEM(rootPEM)
	if err != nil {
		t.Fatalf("CertificateFromPEM(root): %v", err)
	}

	reqBody, err := json.Marshal(rfc6962.AddChainRequest{
		Chain: [][]byte{leafCert.Raw, rootCert.Raw},
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://"+origin+"/ct/v1/add-chain", bytes.NewReader(reqBody))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /ct/v1/add-chain status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var resp rfc6962.AddChainResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("json.Unmarshal(resp): %v", err)
	}

	// Verify SCT LogID and ML-DSA-44 signature.
	pubDER, err := x509.MarshalPKIXPublicKey(logSigner.Public())
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	wantLogID := sha256.Sum256(pubDER)
	if !bytes.Equal(resp.ID, wantLogID[:]) {
		t.Fatalf("SCT LogID = %x, want %x", resp.ID, wantLogID)
	}

	var ds rfc6962.DigitallySigned
	if rest, err := tlstypes.Unmarshal(resp.Signature, &ds); err != nil {
		t.Fatalf("tlstypes.Unmarshal(Signature): %v", err)
	} else if len(rest) != 0 {
		t.Fatalf("unexpected trailing bytes in DigitallySigned: %d", len(rest))
	}
	if ds.Algorithm != tlstypes.MLDSA44 {
		t.Fatalf("SCT signature algorithm = %v, want %v", ds.Algorithm, tlstypes.MLDSA44)
	}

	extBytes, err := base64.StdEncoding.DecodeString(resp.Extensions)
	if err != nil {
		t.Fatalf("DecodeString(Extensions): %v", err)
	}
	sctInput := *staticct.NewCertificateTimestamp(extBytes, resp.Timestamp, false, leafCert.Raw, [32]byte{})
	rawSCT, err := tlstypes.Marshal(sctInput)
	if err != nil {
		t.Fatalf("tlstypes.Marshal(sctInput): %v", err)
	}
	if err := ct.VerifyDigitallySigned(logSigner.Public(), rawSCT, ds); err != nil {
		t.Fatalf("SCT signature verification failed: %v", err)
	}

	// Verify published checkpoint has ONLY the ML-DSA-44 signature and verifies cleanly.
	cpRaw, err := os.ReadFile(filepath.Join(storageDir, "checkpoint"))
	if err != nil {
		t.Fatalf("ReadFile(checkpoint): %v", err)
	}
	cpVerifier, err := ct.NewCpVerifier(logSigner.Public(), origin)
	if err != nil {
		t.Fatalf("ct.NewCpVerifier: %v", err)
	}
	cp, _, cpNote, err := tfl.ParseCheckpoint(cpRaw, origin, cpVerifier)
	if err != nil {
		t.Fatalf("ParseCheckpoint: %v\ncheckpoint:\n%s", err, string(cpRaw))
	}
	if cp.Size != 1 {
		t.Fatalf("checkpoint size = %d, want 1", cp.Size)
	}
	if len(cpNote.Sigs) != 1 || len(cpNote.UnverifiedSigs) != 0 {
		t.Fatalf("checkpoint signatures = %d verified, %d unverified; want 1 verified, 0 unverified", len(cpNote.Sigs), len(cpNote.UnverifiedSigs))
	}
}
