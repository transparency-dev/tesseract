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
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/ctonly"
	tposix "github.com/transparency-dev/tessera/storage/posix"
	badger_as "github.com/transparency-dev/tessera/storage/posix/antispam"
	"github.com/transparency-dev/tesseract/internal/testdata"
	"github.com/transparency-dev/tesseract/internal/types/rfc6962"
	"github.com/transparency-dev/tesseract/internal/types/staticct"
	"github.com/transparency-dev/tesseract/internal/x509util"
	"github.com/transparency-dev/tesseract/storage"
	"github.com/transparency-dev/tesseract/storage/posix"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"golang.org/x/mod/sumdb/note"
)

var (
	// Test root
	testRootPath = "../testdata/test_root_ca_cert.pem"

	// Arbitrary time for use in tests
	fakeTimeStart = time.Date(2016, 7, 22, 11, 01, 13, 0, time.UTC)
	// TODO(phbnf): this doesn't need to be gloabal, but it easier until
	// TimeSource belongs to hOpts.
	timeSource = newFakeTimeSource(fakeTimeStart)

	// Arbitrary origin for tests
	origin = "example.com"
	prefix = "/" + origin

	// POSIX subdirectory
	logDir           = "log"
	maxCertChainSize = int64(512 << 10) // 512 KiB
)

// metricReader collects the metrics recorded by this package in tests.
var metricReader = sdkmetric.NewManualReader()

func TestMain(m *testing.M) {
	// Instruments are created from the global MeterProvider at init time, and
	// delegate to whichever MeterProvider is set first.
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader)))
	os.Exit(m.Run())
}

// httpMetricCounts returns the current number of responses recorded in the
// response counter and the request duration histogram for an operation and
// status code.
func httpMetricCounts(t *testing.T, op string, code int) (rsp, duration int64) {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect(): %v", err)
	}
	match := func(set attribute.Set) bool {
		gotOp, _ := set.Value(operationKey)
		gotCode, _ := set.Value(codeKey)
		return gotOp.AsString() == op && gotCode.AsInt64() == int64(code)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case "tesseract.http.response.count":
				for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
					if match(dp.Attributes) {
						rsp += dp.Value
					}
				}
			case "tesseract.http.request.duration":
				for _, dp := range m.Data.(metricdata.Histogram[float64]).DataPoints {
					if match(dp.Attributes) {
						duration += int64(dp.Count)
					}
				}
			}
		}
	}
	return rsp, duration
}

func hOpts() *HandlerOptions {
	return &HandlerOptions{
		Deadline:           time.Millisecond * 2000,
		RequestLog:         &DefaultRequestLog{},
		MaskInternalErrors: false,
		TimeSource:         timeSource,
		PathPrefix:         prefix,
	}

}

type fixedTimeSource struct {
	fakeTime time.Time
}

// newFakeTimeSource creates a fixedTimeSource instance
func newFakeTimeSource(t time.Time) *fixedTimeSource {
	return &fixedTimeSource{fakeTime: t}
}

// Reset reinitializes the fake time source
func (f *fixedTimeSource) Reset() {
	f.fakeTime = fakeTimeStart
}

// Now returns the time value this instance contains
func (f *fixedTimeSource) Now() time.Time {
	return f.fakeTime
}

// Add1m increments time by 1 minute
func (f *fixedTimeSource) Add1m() {
	f.fakeTime = f.fakeTime.Add(time.Minute)
}

// setupTestLog creates a test TesseraCT log using a POSIX backend.
//
// It returns the log and the path to the storage directory.
func setupTestLog(t *testing.T, enablePubAwaiter bool) (*log, string) {
	t.Helper()
	storageDir := t.TempDir()

	sctSigner, err := setupSCTSigner(fakeSignature)
	if err != nil {
		t.Fatalf("Failed to create test signer: %v", err)
	}

	roots := x509util.NewPEMCertPool()
	if err := roots.AppendCertsFromPEMFile(testRootPath); err != nil {
		t.Fatalf("Failed to read trusted roots: %v", err)
	}

	cv := chainValidator{
		trustedRoots:    roots,
		rejectExpired:   false,
		rejectUnexpired: false,
	}

	log, err := NewLog(t.Context(), origin, sctSigner.signer, cv, newPOSIXStorageFunc(t, storageDir, enablePubAwaiter), timeSource)
	if err != nil {
		t.Fatalf("newLog(): %v", err)
	}

	return log, storageDir
}

// setupTestServer creates a test TesseraCT server with a single endpoint at path.
func setupTestServer(t *testing.T, log *log, path string, hOpts *HandlerOptions) *httptest.Server {
	t.Helper()

	handlers := NewPathHandlers(t.Context(), hOpts, log)
	handler, ok := handlers[path]
	if !ok {
		t.Fatalf("Handler not found: %s", path)
	}

	return httptest.NewServer(handler)
}

// newPOSIXStorageFunc returns a function to create a new storage.CTStorage instance with:
//   - a POSIX Tessera storage driver
//   - a Badger Tessera antispam database
//   - a POSIX issuer storage system
//
// It also prepares directories to host the log and the deduplication database.
func newPOSIXStorageFunc(t *testing.T, root string, enablePubAwaiter bool) storage.CreateStorage {
	t.Helper()

	return func(ctx context.Context, signer note.Signer) (*storage.CTStorage, error) {
		driver, err := tposix.New(ctx, tposix.Config{Path: path.Join(root, logDir)})
		if err != nil {
			t.Fatalf("Failed to initialize POSIX Tessera storage driver: %v", err)
		}

		asOpts := badger_as.AntispamOpts{
			MaxBatchSize:      5000,
			PushbackThreshold: 1024,
		}
		antispam, err := badger_as.NewAntispam(ctx, path.Join(root, "dedup.db"), asOpts)
		if err != nil {
			t.Fatalf("Failed to create new GCP antispam storage: %v", err)
		}

		opts := tessera.NewAppendOptions().
			WithCheckpointSigner(signer).
			WithCTLayout().
			WithAntispam(256, antispam).
			WithCheckpointInterval(time.Second)

		appender, _, reader, err := tessera.NewAppender(ctx, driver, opts)
		if err != nil {
			t.Fatalf("Failed to initialize POSIX Tessera appender: %v", err)
		}

		issuerStorage, err := posix.NewIssuerStorage(ctx, path.Join(root, logDir))
		if err != nil {
			t.Fatalf("failed to initialize InMemory issuer storage: %v", err)
		}

		sopts := storage.CTStorageOptions{
			Appender:            appender,
			Reader:              reader,
			IssuerStorage:       issuerStorage,
			AwaiterPollInterval: 20 * time.Millisecond,
			EnablePubAwaiter:    enablePubAwaiter,
		}
		s, err := storage.NewCTStorage(t.Context(), &sopts)
		if err != nil {
			t.Fatalf("Failed to initialize CTStorage: %v", err)
		}
		return s, nil
	}
}

func getHandlers(t *testing.T, handlers pathHandlers) pathHandlers {
	t.Helper()
	path := path.Join(prefix, rfc6962.GetRootsPath)
	handler, ok := handlers[path]
	if !ok {
		t.Fatalf("%q path not registered", rfc6962.GetRootsPath)
	}
	return pathHandlers{path: handler}
}

func postHandlers(t *testing.T, handlers pathHandlers) pathHandlers {
	t.Helper()
	addChainPath := path.Join(prefix, rfc6962.AddChainPath)
	addPreChainPath := path.Join(prefix, rfc6962.AddPreChainPath)

	addChainHandler, ok := handlers[addChainPath]
	if !ok {
		t.Fatalf("%q path not registered", rfc6962.AddPreChainStr)
	}
	addPreChainHandler, ok := handlers[addPreChainPath]
	if !ok {
		t.Fatalf("%q path not registered", rfc6962.AddPreChainStr)
	}

	return map[string]appHandler{
		addChainPath:    addChainHandler,
		addPreChainPath: addPreChainHandler,
	}
}

func TestPostHandlersRejectGet(t *testing.T) {
	log, _ := setupTestLog(t, false)
	handlers := NewPathHandlers(t.Context(), hOpts(), log)

	// Anything in the post handler list should reject GET
	for path, handler := range postHandlers(t, handlers) {
		t.Run(path, func(t *testing.T) {
			s := httptest.NewServer(handler)
			defer s.Close()

			resp, err := http.Get(s.URL + path)
			if err != nil {
				t.Fatalf("http.Get(%s)=(_,%q); want (_,nil)", path, err)
			}
			if got, want := resp.StatusCode, http.StatusMethodNotAllowed; got != want {
				t.Errorf("http.Get(%s)=(%d,nil); want (%d,nil)", path, got, want)
			}
		})
	}
}

func TestGetHandlersRejectPost(t *testing.T) {
	log, _ := setupTestLog(t, false)
	handlers := NewPathHandlers(t.Context(), hOpts(), log)

	// Anything in the get handler list should reject POST.
	for path, handler := range getHandlers(t, handlers) {
		t.Run(path, func(t *testing.T) {
			s := httptest.NewServer(handler)
			defer s.Close()

			resp, err := http.Post(s.URL+path, "application/json", nil)
			if err != nil {
				t.Fatalf("http.Post(%s)=(_,%q); want (_,nil)", path, err)
			}
			if got, want := resp.StatusCode, http.StatusMethodNotAllowed; got != want {
				t.Errorf("http.Post(%s)=(%d,nil); want (%d,nil)", path, got, want)
			}
		})
	}
}

func TestPostHandlersFailure(t *testing.T) {
	var tests = []struct {
		descr string
		body  string
		want  int
	}{
		{"nil", "", http.StatusBadRequest},
		{"''", "", http.StatusBadRequest},
		{"malformed-json", "{ !$%^& not valid json ", http.StatusBadRequest},
		{"empty-chain", `{ "chain": [] }`, http.StatusBadRequest},
		{"wrong-chain", `{ "chain": [ "test" ] }`, http.StatusBadRequest},
		{"too-large-body", fmt.Sprintf(`{ "chain": [ "%s" ] }`, strings.Repeat("A", int(maxCertChainSize+1))), http.StatusRequestEntityTooLarge},
	}

	log, _ := setupTestLog(t, false)
	handlers := NewPathHandlers(t.Context(), hOpts(), log)

	for path, handler := range postHandlers(t, handlers) {
		t.Run(path, func(t *testing.T) {
			s := httptest.NewServer(http.MaxBytesHandler(handler, maxCertChainSize))

			for _, test := range tests {
				var bodyReader io.Reader
				if test.body != "" {
					bodyReader = strings.NewReader(test.body)
				}
				resp, err := http.Post(s.URL+path, "application/json", bodyReader)
				if err != nil {
					t.Errorf("http.Post(%s,%s)=(_,%q); want (_,nil)", path, test.descr, err)
					continue
				}
				if resp.StatusCode != test.want {
					t.Errorf("http.Post(%s,%s)=(%d,nil); want (%d,nil)", path, test.descr, resp.StatusCode, test.want)
				}
			}
		})
	}
}

func TestNewPathHandlers(t *testing.T) {
	log, _ := setupTestLog(t, false)
	t.Run("Handlers", func(t *testing.T) {
		handlers := NewPathHandlers(t.Context(), &HandlerOptions{PathPrefix: prefix}, log)
		// Check each entrypoint has a handler
		if got, want := len(handlers), len(entrypoints); got != want {
			t.Fatalf("len(info.handler)=%d; want %d", got, want)
		}

		// We want to see the same set of handler names and paths that we think we registered.
		var hNames []entrypointName
		var hPaths []string
		for p, v := range handlers {
			hNames = append(hNames, v.name)
			hPaths = append(hPaths, p)
		}

		if !cmp.Equal(entrypoints, hNames, cmpopts.SortSlices(func(n1, n2 entrypointName) bool {
			return n1 < n2
		})) {
			t.Errorf("Handler names mismatch got: %v, want: %v", hNames, entrypoints)
		}

		entrypaths := []string{prefix + rfc6962.AddChainPath, prefix + rfc6962.AddPreChainPath, prefix + rfc6962.GetRootsPath}
		if !cmp.Equal(entrypaths, hPaths, cmpopts.SortSlices(func(n1, n2 string) bool {
			return n1 < n2
		})) {
			t.Errorf("Handler paths mismatch got: %v, want: %v", hPaths, entrypaths)
		}
	})
}

func mustParseChain(t *testing.T, isPrecert bool, pemChain []string, rootDER []byte, timestamp time.Time) (*ctonly.Entry, []*x509.Certificate) {
	t.Helper()
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate(root): %v", err)
	}
	rawChain := chainFromPEMs(t, pemChain...)
	leafChain := make([]*x509.Certificate, 0, len(rawChain)+1)
	for _, der := range rawChain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("x509.ParseCertificate(): %v", err)
		}
		leafChain = append(leafChain, c)
	}
	if !leafChain[len(leafChain)-1].Equal(root) {
		// The submitted chain may not include a root, but the generated LogLeaf will.
		leafChain = append(leafChain, root)
	}
	entry, err := x509util.EntryFromChain(leafChain, isPrecert, uint64(timestamp.UnixMilli()))
	if err != nil {
		t.Fatalf("Failed to create entry")
	}

	return entry, leafChain
}

func TestGetRoots(t *testing.T) {
	log, _ := setupTestLog(t, false)
	server := setupTestServer(t, log, path.Join(prefix, rfc6962.GetRootsPath), hOpts())
	defer server.Close()

	resp, err := http.Get(server.URL + path.Join(prefix, rfc6962.GetRootsPath))
	if err != nil {
		t.Fatalf("Failed to get roots: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Unexpected status code: %v", resp.StatusCode)
	}

	var roots rfc6962.GetRootsResponse
	err = json.NewDecoder(resp.Body).Decode(&roots)
	if err != nil {
		t.Errorf("Failed to decode response: %v", err)
	}

	if got, want := len(roots.Certificates), 1; got != want {
		t.Errorf("Unexpected number of certificates: got %d, want %d", got, want)
	}

	got, err := base64.StdEncoding.DecodeString(roots.Certificates[0])
	if err != nil {
		t.Errorf("Failed to decode certificate: %v", err)
	}
	want, _ := pem.Decode([]byte(testdata.CACertPEM))
	if !bytes.Equal(got, want.Bytes) {
		t.Errorf("Unexpected root: got %s, want %s", roots.Certificates[0], base64.StdEncoding.EncodeToString(want.Bytes))
	}
}

// TODO(phboneff): this could just be a parseBodyJSONChain test
func TestAddChainWhitespace(t *testing.T) {
	// Throughout we use variants of a hard-coded POST body derived from a chain of:
	// testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM
	cert, rest := pem.Decode([]byte(testdata.CertFromIntermediate))
	if len(rest) > 0 {
		t.Fatalf("got %d bytes remaining after decoding cert, want 0", len(rest))
	}
	certB64 := base64.StdEncoding.EncodeToString(cert.Bytes)
	intermediate, rest := pem.Decode([]byte(testdata.IntermediateFromRoot))
	if len(rest) > 0 {
		t.Fatalf("got %d bytes remaining after decoding intermediate, want 0", len(rest))
	}
	intermediateB64 := base64.StdEncoding.EncodeToString(intermediate.Bytes)

	// Break the JSON into chunks:
	intro := "{\"chain\""
	// followed by colon then the first line of the PEM file
	chunk1a := "[\"" + certB64[:64]
	// straight into rest of first entry
	chunk1b := certB64[64:] + "\""
	// followed by comma then
	chunk2 := "\"" + intermediateB64 + "\""
	epilog := "]}\n"

	var tests = []struct {
		descr string
		body  string
		want  int
	}{
		{
			descr: "valid",
			body:  intro + ":" + chunk1a + chunk1b + "," + chunk2 + epilog,
			want:  http.StatusOK,
		},
		{
			descr: "valid-space-between",
			body:  intro + " : " + chunk1a + chunk1b + " , " + chunk2 + epilog,
			want:  http.StatusOK,
		},
		{
			descr: "valid-newline-between",
			body:  intro + " : " + chunk1a + chunk1b + ",\n" + chunk2 + epilog,
			want:  http.StatusOK,
		},
		{
			descr: "invalid-raw-newline-in-string",
			body:  intro + ":" + chunk1a + "\n" + chunk1b + "," + chunk2 + epilog,
			want:  http.StatusBadRequest,
		},
		{
			descr: "valid-escaped-newline-in-string",
			body:  intro + ":" + chunk1a + "\\n" + chunk1b + "," + chunk2 + epilog,
			want:  http.StatusOK,
		},
	}

	log, _ := setupTestLog(t, false)
	server := setupTestServer(t, log, path.Join(prefix, rfc6962.AddChainPath), hOpts())
	defer server.Close()

	for _, test := range tests {
		t.Run(test.descr, func(t *testing.T) {
			resp, err := http.Post(server.URL+rfc6962.AddChainPath, "application/json", strings.NewReader(test.body))
			if err != nil {
				t.Fatalf("http.Post(%s)=(_,%q); want (_,nil)", rfc6962.AddChainPath, err)
			}
			if got, want := resp.StatusCode, test.want; got != want {
				t.Errorf("http.Post(%s)=(%d,nil); want (%d,nil)", rfc6962.AddChainPath, got, want)
			}
		})
	}
}

func TestAddChain(t *testing.T) {
	var tests = []struct {
		descr         string
		chain         []string
		want          int
		wantIdx       uint64
		wantLogSize   uint64
		wantTimestamp time.Time
	}{
		{
			descr: "leaf-only",
			chain: []string{testdata.CertFromIntermediate},
			want:  http.StatusBadRequest,
		},
		{
			descr: "wrong-entry-type",
			chain: []string{testdata.PreCertFromIntermediate},
			want:  http.StatusBadRequest,
		},
		{
			descr:         "success",
			chain:         []string{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
			wantIdx:       0,
			wantLogSize:   1,
			wantTimestamp: fakeTimeStart.Add(3 * time.Minute),
			want:          http.StatusOK,
		},
		{
			descr:         "success-duplicate",
			chain:         []string{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
			wantIdx:       0,
			wantLogSize:   1,
			wantTimestamp: fakeTimeStart.Add(3 * time.Minute),
			want:          http.StatusOK,
		},
		{
			descr:         "success-not-duplicate",
			chain:         []string{testdata.TestCertPEM, testdata.CACertPEM},
			wantIdx:       1,
			wantLogSize:   2,
			wantTimestamp: fakeTimeStart.Add(5 * time.Minute),
			want:          http.StatusOK,
		},
		{
			descr:         "success-without-root-duplicate",
			chain:         []string{testdata.CertFromIntermediate, testdata.IntermediateFromRoot},
			wantIdx:       0,
			wantLogSize:   2,
			wantTimestamp: fakeTimeStart.Add(3 * time.Minute),
			want:          http.StatusOK,
		},
	}

	log, dir := setupTestLog(t, false)
	server := setupTestServer(t, log, path.Join(prefix, rfc6962.AddChainPath), hOpts())
	defer server.Close()
	defer timeSource.Reset()

	for _, test := range tests {
		// Increment time to make it unique for each test case.
		timeSource.Add1m()
		t.Run(test.descr, func(t *testing.T) {
			pool := loadCertsIntoPoolOrDie(t, test.chain)
			chain := createJSONChain(t, pool)

			resp, err := http.Post(server.URL+rfc6962.AddChainPath, "application/json", chain)

			if err != nil {
				t.Fatalf("http.Post(%s)=(_,%q); want (_,nil)", rfc6962.AddChainPath, err)
			}
			if got, want := resp.StatusCode, test.want; got != want {
				t.Errorf("http.Post(%s)=(%d,nil); want (%d,nil)", rfc6962.AddChainPath, got, want)
			}
			if test.want == http.StatusOK {
				unseqEntry, wantIssChain := mustParseChain(t, false, test.chain, log.chainValidator.Roots()[0], test.wantTimestamp)

				var gotRsp rfc6962.AddChainResponse
				if err := json.NewDecoder(resp.Body).Decode(&gotRsp); err != nil {
					t.Fatalf("json.Decode()=%v; want nil", err)
				}
				if got, want := rfc6962.Version(gotRsp.SCTVersion), rfc6962.V1; got != want {
					t.Errorf("resp.SCTVersion=%v; want %v", got, want)
				}
				if got, want := gotRsp.ID, demoLogID[:]; !bytes.Equal(got, want) {
					t.Errorf("resp.ID=%v; want %v", got, want)
				}
				if got, want := gotRsp.Timestamp, uint64(test.wantTimestamp.UnixMilli()); got != want {
					t.Errorf("resp.Timestamp=%d; want %d", got, want)
				}
				if got, want := hex.EncodeToString(gotRsp.Signature), "040300067369676e6564"; got != want {
					t.Errorf("resp.Signature=%s; want %s", got, want)
				}

				// Check that the Extensions contains the expected index.
				idx, err := staticct.ParseCTExtensionsB64(gotRsp.Extensions)
				if err != nil {
					t.Errorf("Failed to parse extensions %q: %v", gotRsp.Extensions, err)
				}
				if got, want := idx, test.wantIdx; got != want {
					t.Errorf("resp.Extensions.Index=%d; want %d", got, want)
				}

				// Check that the leaf bundle contains the expected leaf.
				bPath := path.Join(dir, logDir, "tile/data", layout.NWithSuffix(0, test.wantLogSize/layout.EntryBundleWidth, uint8(test.wantLogSize)))
				bundle, err := os.ReadFile(bPath)
				if err != nil {
					t.Errorf("Failed to read leaf bundle at %q: %v", bPath, err)
				}
				eBundle := staticct.EntryBundle{}
				if err := eBundle.UnmarshalText(bundle); err != nil {
					t.Errorf("Failed to parse entry bundle: %v", err)
				}
				if uint64(len(eBundle.Entries)) < test.wantIdx {
					t.Errorf("Got %d entries, want %d", len(eBundle.Entries), test.wantIdx)
				}
				gotEntry := staticct.Entry{}
				if err := gotEntry.UnmarshalText(eBundle.Entries[test.wantIdx]); err != nil {
					t.Errorf("Failed to parse log entry: %v", err)
				}
				wantEntry := staticct.Entry{}
				if err := wantEntry.UnmarshalText(unseqEntry.LeafData(test.wantIdx)); err != nil {
					t.Errorf("Failed to parse log entry: %v", err)
				}
				if diff := cmp.Diff(wantEntry, gotEntry); diff != "" {
					t.Errorf("Logged entry mismatch (-want +got):\n%s", diff)
				}

				// Check that the issuers have been populated correctly.
				for _, wantIss := range wantIssChain[1:] {
					key := sha256.Sum256(wantIss.Raw)
					issPath := path.Join(dir, logDir, staticct.IssuersPrefix, hex.EncodeToString(key[:]))
					gotIss, err := os.ReadFile(issPath)
					if err != nil {
						t.Errorf("Failed to read issuer at %q: %v", issPath, err)
					}
					if !bytes.Equal(gotIss, wantIss.Raw) {
						t.Errorf("Issuer mismatch: got %s, want %s", gotIss, wantIss.Raw)
					}
				}

				// TODO(phbnf): check inclusion proof
				// TODO(phbnf): add a test with a backend write failure
			}
		})
	}
}

func TestAddPreChain(t *testing.T) {
	var tests = []struct {
		descr         string
		chain         []string
		want          int
		wantIdx       uint64
		wantLogSize   uint64
		wantTimestamp time.Time
	}{
		{
			descr: "leaf-signed-by-different",
			chain: []string{testdata.PrecertPEMValid, testdata.FakeIntermediateCertPEM},
			want:  http.StatusBadRequest,
		},
		{
			descr: "wrong-entry-type",
			chain: []string{testdata.TestCertPEM},
			want:  http.StatusBadRequest,
		},
		{
			descr:         "success",
			chain:         []string{testdata.PrecertPEMValid, testdata.CACertPEM},
			want:          http.StatusOK,
			wantIdx:       0,
			wantLogSize:   1,
			wantTimestamp: fakeTimeStart.Add(3 * time.Minute),
		},
		{
			descr:         "success-duplicate",
			chain:         []string{testdata.PrecertPEMValid, testdata.CACertPEM},
			want:          http.StatusOK,
			wantIdx:       0,
			wantLogSize:   1,
			wantTimestamp: fakeTimeStart.Add(3 * time.Minute),
		},
		{
			descr:         "success-with-intermediate",
			chain:         []string{testdata.PreCertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
			want:          http.StatusOK,
			wantIdx:       1,
			wantLogSize:   2,
			wantTimestamp: fakeTimeStart.Add(5 * time.Minute),
		},
		{
			descr:         "success-without-root-duplicate",
			chain:         []string{testdata.PrecertPEMValid},
			want:          http.StatusOK,
			wantIdx:       0,
			wantLogSize:   2,
			wantTimestamp: fakeTimeStart.Add(3 * time.Minute),
		},
	}

	log, dir := setupTestLog(t, false)
	server := setupTestServer(t, log, path.Join(prefix, rfc6962.AddPreChainPath), hOpts())
	defer server.Close()
	defer timeSource.Reset()

	for _, test := range tests {
		// Increment time to make it unique for each test case.
		timeSource.Add1m()
		t.Run(test.descr, func(t *testing.T) {
			pool := loadCertsIntoPoolOrDie(t, test.chain)
			chain := createJSONChain(t, pool)

			resp, err := http.Post(server.URL+rfc6962.AddPreChainPath, "application/json", chain)
			if err != nil {
				t.Fatalf("http.Post(%s)=(_,%q); want (_,nil)", rfc6962.AddPreChainPath, err)
			}
			if got, want := resp.StatusCode, test.want; got != want {
				t.Errorf("http.Post(%s)=(%d,nil); want (%d,nil)", rfc6962.AddPreChainPath, got, want)
			}
			if test.want == http.StatusOK {
				unseqEntry, wantIssChain := mustParseChain(t, true, test.chain, log.chainValidator.Roots()[0], test.wantTimestamp)

				var gotRsp rfc6962.AddChainResponse
				if err := json.NewDecoder(resp.Body).Decode(&gotRsp); err != nil {
					t.Fatalf("json.Decode()=%v; want nil", err)
				}
				if got, want := rfc6962.Version(gotRsp.SCTVersion), rfc6962.V1; got != want {
					t.Errorf("resp.SCTVersion=%v; want %v", got, want)
				}
				if got, want := gotRsp.ID, demoLogID[:]; !bytes.Equal(got, want) {
					t.Errorf("resp.ID=%v; want %v", got, want)
				}
				if got, want := gotRsp.Timestamp, uint64(test.wantTimestamp.UnixMilli()); got != want {
					t.Errorf("resp.Timestamp=%d; want %d", got, want)
				}
				if got, want := hex.EncodeToString(gotRsp.Signature), "040300067369676e6564"; got != want {
					t.Errorf("resp.Signature=%s; want %s", got, want)
				}

				// Check that the Extensions contains the expected index.
				idx, err := staticct.ParseCTExtensionsB64(gotRsp.Extensions)
				if err != nil {
					t.Errorf("Failed to parse extensions %q: %v", gotRsp.Extensions, err)
				}
				if got, want := idx, test.wantIdx; got != want {
					t.Errorf("resp.Extensions.Index=%d; want %d", got, want)
				}

				// Check that the leaf bundle contains the expected leaf.
				bPath := path.Join(dir, logDir, "tile/data", layout.NWithSuffix(0, test.wantLogSize/layout.EntryBundleWidth, uint8(test.wantLogSize)))
				bundle, err := os.ReadFile(bPath)
				if err != nil {
					t.Errorf("Failed to read leaf bundle at %q: %v", bPath, err)
				}
				eBundle := staticct.EntryBundle{}
				if err := eBundle.UnmarshalText(bundle); err != nil {
					t.Errorf("Failed to parse entry bundle: %v", err)
				}
				if uint64(len(eBundle.Entries)) < test.wantIdx {
					t.Errorf("Got %d entries, want %d", len(eBundle.Entries), test.wantIdx)
				}
				gotEntry := staticct.Entry{}
				if err := gotEntry.UnmarshalText(eBundle.Entries[test.wantIdx]); err != nil {
					t.Errorf("Failed to parse log entry: %v", err)
				}
				wantEntry := staticct.Entry{}
				if err := wantEntry.UnmarshalText(unseqEntry.LeafData(test.wantIdx)); err != nil {
					t.Errorf("Failed to parse log entry: %v", err)
				}
				if diff := cmp.Diff(wantEntry, gotEntry); diff != "" {
					t.Errorf("Logged entry mismatch (-want +got):\n%s", diff)
				}

				// Check that the issuers have been populated correctly.
				for _, wantIss := range wantIssChain[1:] {
					key := sha256.Sum256(wantIss.Raw)
					issPath := path.Join(dir, logDir, staticct.IssuersPrefix, hex.EncodeToString(key[:]))
					gotIss, err := os.ReadFile(issPath)
					if err != nil {
						t.Errorf("Failed to read issuer at %q: %v", issPath, err)
					}
					if !bytes.Equal(gotIss, wantIss.Raw) {
						t.Errorf("Issuer mismatch: got %s, want %s", gotIss, wantIss.Raw)
					}
				}

				// TODO(phbnf): check inclusion proof
				// TODO(phboneff): add a test with a backend write failure
			}
		})
	}
}

type fakeStorage struct {
	addErr    error
	futureErr error
}

func (f *fakeStorage) Add(_ context.Context, _ *ctonly.Entry) (tessera.IndexFuture, error) {
	if f.addErr != nil {
		return nil, f.addErr
	}
	return func() (tessera.Index, error) {
		return tessera.Index{}, f.futureErr
	}, nil
}

func (f *fakeStorage) DedupFuture(_ context.Context, _ tessera.IndexFuture) (rfc6962.CertificateTimestamp, error) {
	return rfc6962.CertificateTimestamp{}, nil
}

func (f *fakeStorage) AddIssuerChain(_ context.Context, _ [][]byte) error {
	return nil
}

func (f *fakeStorage) Shutdown(_ context.Context) error {
	return nil
}

func TestAddChainStorageErrors(t *testing.T) {
	sctSigner, err := setupSCTSigner(fakeSignature)
	if err != nil {
		t.Fatalf("Failed to create test signer: %v", err)
	}
	roots := x509util.NewPEMCertPool()
	if err := roots.AppendCertsFromPEMFile(testRootPath); err != nil {
		t.Fatalf("Failed to read trusted roots: %v", err)
	}
	cv := chainValidator{
		trustedRoots: roots,
	}

	endpoints := []struct {
		name  string
		path  string
		chain []string
	}{
		{
			name:  "add-chain",
			path:  rfc6962.AddChainPath,
			chain: []string{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
		},
		{
			name:  "add-pre-chain",
			path:  rfc6962.AddPreChainPath,
			chain: []string{testdata.PrecertPEMValid, testdata.CACertPEM},
		},
	}

	for _, test := range []struct {
		desc           string
		addErr         error
		futureErr      error
		wantStatus     int
		wantRetryAfter bool
	}{
		{
			desc:       "add returns ErrEntryTooLarge",
			addErr:     tessera.ErrEntryTooLarge,
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			desc:       "add returns wrapped ErrEntryTooLarge",
			addErr:     fmt.Errorf("error waiting for integration: %w", fmt.Errorf("%w: entry data (300000 > 262144)", tessera.ErrEntryTooLarge)),
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			desc:       "future returns ErrEntryTooLarge",
			futureErr:  tessera.ErrEntryTooLarge,
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			desc:       "future returns wrapped ErrEntryTooLarge",
			futureErr:  fmt.Errorf("%w: too many chain fingerprints (65 > 64)", tessera.ErrEntryTooLarge),
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			desc:           "add returns ErrPushbackAntispam",
			addErr:         fmt.Errorf("wrapped: %w", tessera.ErrPushbackAntispam),
			wantStatus:     http.StatusTooManyRequests,
			wantRetryAfter: true,
		},
		{
			desc:           "add returns ErrPushbackIntegration",
			addErr:         fmt.Errorf("wrapped: %w", tessera.ErrPushbackIntegration),
			wantStatus:     http.StatusTooManyRequests,
			wantRetryAfter: true,
		},
		{
			desc:           "add returns ErrPushback",
			addErr:         fmt.Errorf("wrapped: %w", tessera.ErrPushback),
			wantStatus:     http.StatusTooManyRequests,
			wantRetryAfter: true,
		},
		{
			desc:           "future returns ErrPushback",
			futureErr:      fmt.Errorf("wrapped: %w", tessera.ErrPushback),
			wantStatus:     http.StatusTooManyRequests,
			wantRetryAfter: true,
		},
		{
			desc:       "add returns unexpected error",
			addErr:     errors.New("boom"),
			wantStatus: http.StatusInternalServerError,
		},
		{
			desc:       "future returns unexpected error",
			futureErr:  errors.New("boom"),
			wantStatus: http.StatusInternalServerError,
		},
	} {
		t.Run(test.desc, func(t *testing.T) {
			l := &log{
				origin:         origin,
				signSCT:        sctSigner.Sign,
				chainValidator: cv,
				storage: &fakeStorage{
					addErr:    test.addErr,
					futureErr: test.futureErr,
				},
			}
			for _, ep := range endpoints {
				t.Run(ep.name, func(t *testing.T) {
					server := setupTestServer(t, l, path.Join(prefix, ep.path), hOpts())
					defer server.Close()

					pool := loadCertsIntoPoolOrDie(t, ep.chain)
					resp, err := server.Client().Post(server.URL+ep.path, "application/json", createJSONChain(t, pool))
					if err != nil {
						t.Fatalf("http.Post(%s): %v", ep.path, err)
					}
					defer func() { _ = resp.Body.Close() }()

					if got, want := resp.StatusCode, test.wantStatus; got != want {
						t.Errorf("http.Post(%s) status = %d, want %d", ep.path, got, want)
					}
					if gotRetryAfter := resp.Header.Get("Retry-After") != ""; gotRetryAfter != test.wantRetryAfter {
						t.Errorf("http.Post(%s) has Retry-After = %t, want %t", ep.path, gotRetryAfter, test.wantRetryAfter)
					}
				})
			}
		})
	}
}

// statusRecordingRequestLog records the status codes passed to the request log.
type statusRecordingRequestLog struct {
	DefaultRequestLog
	statuses []int
}

func (s *statusRecordingRequestLog) status(_ context.Context, code int) {
	s.statuses = append(s.statuses, code)
}

// TestHandlersRecordStatus checks that the status code recorded in the
// request log and metrics is the one sent to the client, on every code path.
func TestHandlersRecordStatus(t *testing.T) {
	chain := []string{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM}
	preChain := []string{testdata.PrecertPEMValid, testdata.CACertPEM}

	for _, test := range []struct {
		descr  string
		method string
		path   string
		chain  []string
		// deadline overrides the default handler deadline, if set.
		deadline time.Duration
		// clientClosed simulates a client which has gone away: net/http cancels
		// the request context when the client connection is closed.
		clientClosed bool
		// handler overrides the real handler, if set.
		handler func(context.Context, *HandlerOptions, *log, http.ResponseWriter, *http.Request) (int, []attribute.KeyValue, error)
		// wantPanic is true if the handler is expected to panic. In this case,
		// net/http aborts the connection and the client receives no response.
		wantPanic bool
		want      int
	}{
		{
			descr:  "add-chain-ok",
			method: http.MethodPost,
			path:   rfc6962.AddChainPath,
			chain:  chain,
			want:   http.StatusOK,
		},
		{
			descr:  "add-pre-chain-ok",
			method: http.MethodPost,
			path:   rfc6962.AddPreChainPath,
			chain:  preChain,
			want:   http.StatusOK,
		},
		{
			descr:  "wrong-method",
			method: http.MethodGet,
			path:   rfc6962.AddChainPath,
			want:   http.StatusMethodNotAllowed,
		},
		{
			descr:  "wrong-entry-type",
			method: http.MethodPost,
			path:   rfc6962.AddPreChainPath,
			chain:  []string{testdata.TestCertPEM},
			want:   http.StatusBadRequest,
		},
		{
			descr:        "add-chain-client-closed",
			method:       http.MethodPost,
			path:         rfc6962.AddChainPath,
			chain:        chain,
			clientClosed: true,
			want:         ClientClosedRequestStatus,
		},
		{
			descr:        "add-pre-chain-client-closed",
			method:       http.MethodPost,
			path:         rfc6962.AddPreChainPath,
			chain:        preChain,
			clientClosed: true,
			want:         ClientClosedRequestStatus,
		},
		{
			descr:    "server-deadline",
			method:   http.MethodPost,
			path:     rfc6962.AddChainPath,
			chain:    chain,
			deadline: 10 * time.Millisecond,
			want:     http.StatusInternalServerError,
		},
		{
			// The handler failed because of a cancellation which doesn't come from
			// the request, e.g. one of the server's own contexts.
			descr:  "internal-cancellation",
			method: http.MethodPost,
			path:   rfc6962.AddChainPath,
			handler: func(context.Context, *HandlerOptions, *log, http.ResponseWriter, *http.Request) (int, []attribute.KeyValue, error) {
				return http.StatusInternalServerError, nil, fmt.Errorf("internal: %w", context.Canceled)
			},
			want: http.StatusInternalServerError,
		},
		{
			// The client closed the connection, but the handler failed for another reason.
			descr:  "client-closed-unrelated-error",
			method: http.MethodPost,
			path:   rfc6962.AddChainPath,
			handler: func(context.Context, *HandlerOptions, *log, http.ResponseWriter, *http.Request) (int, []attribute.KeyValue, error) {
				return http.StatusInternalServerError, nil, fmt.Errorf("storage failure")
			},
			clientClosed: true,
			want:         http.StatusInternalServerError,
		},
		{
			// No real handler does this: it guards against misbehaving handlers.
			descr:  "non-200-without-error",
			method: http.MethodPost,
			path:   rfc6962.AddChainPath,
			handler: func(context.Context, *HandlerOptions, *log, http.ResponseWriter, *http.Request) (int, []attribute.KeyValue, error) {
				return http.StatusTeapot, nil, nil
			},
			want: http.StatusInternalServerError,
		},
		{
			// No real handler does this: it guards against misbehaving handlers.
			descr:  "panic",
			method: http.MethodPost,
			path:   rfc6962.AddChainPath,
			handler: func(context.Context, *HandlerOptions, *log, http.ResponseWriter, *http.Request) (int, []attribute.KeyValue, error) {
				panic("boom")
			},
			wantPanic: true,
			want:      http.StatusInternalServerError,
		},
	} {
		t.Run(test.descr, func(t *testing.T) {
			log, _ := setupTestLog(t, true)
			rl := &statusRecordingRequestLog{}
			opts := hOpts()
			opts.RequestLog = rl
			if test.deadline != 0 {
				opts.Deadline = test.deadline
			}
			handler, ok := NewPathHandlers(t.Context(), opts, log)[path.Join(prefix, test.path)]
			if !ok {
				t.Fatalf("Handler not found: %s", test.path)
			}
			if test.handler != nil {
				handler.handler = test.handler
			}

			var body io.Reader
			if test.chain != nil {
				body = createJSONChain(t, loadCertsIntoPoolOrDie(t, test.chain))
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.clientClosed {
				cancel()
			}
			req := httptest.NewRequestWithContext(ctx, test.method, "http://"+origin+test.path, body)
			w := httptest.NewRecorder()

			rspBefore, durBefore := httpMetricCounts(t, handler.name, test.want)
			var gotPanic any
			func() {
				defer func() { gotPanic = recover() }()
				handler.ServeHTTP(w, req)
			}()
			rspAfter, durAfter := httpMetricCounts(t, handler.name, test.want)

			if gotPanic != nil != test.wantPanic {
				t.Errorf("ServeHTTP() panic=%v, want panic: %t", gotPanic, test.wantPanic)
			}
			if got := w.Code; !test.wantPanic && got != test.want {
				t.Errorf("ServeHTTP() status=%d, want %d, body: %q", got, test.want, w.Body.String())
			}
			if diff := cmp.Diff([]int{test.want}, rl.statuses); diff != "" {
				t.Errorf("RequestLog status mismatch (-want +got):\n%s", diff)
			}
			if got := rspAfter - rspBefore; got != 1 {
				t.Errorf("response counter with code %d increased by %d, want 1", test.want, got)
			}
			if got := durAfter - durBefore; got != 1 {
				t.Errorf("request duration with code %d recorded %d times, want 1", test.want, got)
			}
		})
	}
}

func TestMaxDedupInFlight(t *testing.T) {
	var tests = []struct {
		descr   string
		chains  [][]string
		wants   []int
		maxRate float64
	}{
		{
			descr: "success",
			chains: [][]string{
				{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
				{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
			},
			maxRate: 100,
			wants:   []int{http.StatusOK, http.StatusOK},
		},
		{
			descr: "dup-not-allowed",
			chains: [][]string{
				{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
				{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
			},
			maxRate: 0,
			wants:   []int{http.StatusOK, http.StatusTooManyRequests},
		},
		{
			descr: "not-a-dup",
			chains: [][]string{
				{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
				{testdata.TestCertPEM, testdata.CACertPEM},
			},
			maxRate: 0,
			wants:   []int{http.StatusOK, http.StatusOK},
		},
	}

	for _, test := range tests {
		t.Run(test.descr, func(t *testing.T) {
			log, _ := setupTestLog(t, false)
			hhOpts := hOpts()
			hhOpts.RateLimits.Dedup(test.maxRate)
			server := setupTestServer(t, log, path.Join(prefix, rfc6962.AddChainPath), hhOpts)
			defer server.Close()
			for i, chain := range test.chains {
				pool := loadCertsIntoPoolOrDie(t, chain)
				chain := createJSONChain(t, pool)

				resp, err := http.Post(server.URL+rfc6962.AddChainPath, "application/json", chain)

				if err != nil {
					t.Fatalf("http.Post(%s)=(_,%q); want (_,nil)", rfc6962.AddChainPath, err)
				}
				if got, want := resp.StatusCode, test.wants[i]; got != want {
					t.Errorf("http.Post(%s)=(%d,nil); want (%d,nil)", rfc6962.AddChainPath, got, want)
				}
			}
		})
	}
}

func TestRateLimiter(t *testing.T) {
	certAge := time.Minute
	notBefore := time.Now().Add(-certAge)

	for _, test := range []struct {
		name       string
		age        time.Duration
		rate       float64
		wantAccept bool
	}{
		{
			name:       "submission is newer than age",
			age:        certAge + time.Second,
			rate:       0,
			wantAccept: true,
		},
		{
			name: "age == submission",
			age:  certAge,
			rate: 0,
		},
		{
			name: "submission is older than age ",
			age:  certAge - time.Second,
			rate: 0,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := RateLimits{}
			r.NotBefore(test.age, test.rate)
			if got := r.AcceptNotBefore(t.Context(), notBefore); got != test.wantAccept {
				t.Fatalf("Got %t want %t", got, test.wantAccept)
			}
		})
	}
}

func TestNotBeforeRateLimit(t *testing.T) {
	tests := []struct {
		descr   string
		chains  [][]string
		wants   []int
		maxRate float64
	}{
		{
			descr: "allowed",
			chains: [][]string{
				{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
				{testdata.TestCertPEM, testdata.CACertPEM},
			},
			maxRate: 100,
			wants:   []int{http.StatusOK, http.StatusOK},
		},
		{
			descr: "rate-limited",
			chains: [][]string{
				{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
			},
			maxRate: 0,
			wants:   []int{http.StatusTooManyRequests},
		},
		{
			descr: "untrusted-does-not-consume-token",
			chains: [][]string{
				{testdata.LeafSignedByFakeIntermediateCertPEM, testdata.FakeIntermediateCertPEM},
				{testdata.CertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM},
				{testdata.TestCertPEM, testdata.CACertPEM},
			},
			maxRate: 1e-9,
			wants:   []int{http.StatusBadRequest, http.StatusOK, http.StatusTooManyRequests},
		},
	}

	for _, test := range tests {
		t.Run(test.descr, func(t *testing.T) {
			log, _ := setupTestLog(t, false)
			hhOpts := hOpts()
			hhOpts.RateLimits.NotBefore(0, test.maxRate)
			server := setupTestServer(t, log, path.Join(prefix, rfc6962.AddChainPath), hhOpts)
			defer server.Close()

			for i, chain := range test.chains {
				pool := loadCertsIntoPoolOrDie(t, chain)
				resp, err := server.Client().Post(server.URL+rfc6962.AddChainPath, "application/json", createJSONChain(t, pool))
				if err != nil {
					t.Fatalf("req %d: Post(%s): %v", i, rfc6962.AddChainPath, err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != test.wants[i] {
					t.Errorf("req %d: Post(%s) status = %d, want %d", i, rfc6962.AddChainPath, resp.StatusCode, test.wants[i])
				}
			}
		})
	}
}

func createJSONChain(t *testing.T, p *x509util.PEMCertPool) io.Reader {
	t.Helper()
	var req rfc6962.AddChainRequest
	req.Chain = append(req.Chain, p.RawCertificates()...)

	var buffer bytes.Buffer
	// It's tempting to avoid creating and flushing the intermediate writer but it doesn't work
	writer := bufio.NewWriter(&buffer)
	err := json.NewEncoder(writer).Encode(&req)
	if err := writer.Flush(); err != nil {
		t.Error(err)
	}

	if err != nil {
		t.Fatalf("Failed to create test json: %v", err)
	}

	return bufio.NewReader(&buffer)
}

func loadCertsIntoPoolOrDie(t *testing.T, certs []string) *x509util.PEMCertPool {
	t.Helper()
	pool := x509util.NewPEMCertPool()
	for _, cert := range certs {
		if parsed, added := pool.AppendCertsFromPEMs([]byte(cert)); parsed <= 0 || parsed != added {
			t.Fatalf("couldn't parse test certs: %v", certs)
		}
	}
	return pool
}

// BenchmarkValidateChain to see how expensive cert validating is.
//
// go test --bench=BenchmarkValidateChain -run='^$' ./internal/ct -v=1 --benchtime=10s
func BenchmarkValidateChain(b *testing.B) {
	rawChain := pemsToDERChain(b, []string{testdata.PreCertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM})
	r := x509util.NewPEMCertPool()
	r.AddDERs([][]byte{rawChain[2]})
	cv := chainValidator{
		trustedRoots: r,
	}

	for b.Loop() {
		_, err := cv.Validate(rawChain, true)
		if err != nil {
			b.Fatalf("Validate: %v", err)
		}
	}
}

func TestSubmissionEndpoint(t *testing.T) {
	tests := []struct {
		name    string
		reqURL  string
		want    string
		wantErr bool
	}{
		{
			name:    "all good",
			reqURL:  "http://hostname.com/path/to/something",
			want:    "hostname.com/path/to/something",
			wantErr: false,
		},
		{
			name:    "all good no path",
			reqURL:  "http://hostname.com/",
			want:    "hostname.com/",
			wantErr: false,
		},
		{
			name:    "all good with port",
			reqURL:  "http://hostname.com:6962/path/to/something",
			want:    "hostname.com/path/to/something",
			wantErr: false,
		},
		{
			name:    "ipv4 host with port",
			reqURL:  "http://127.0.0.1:8080/path/to/something",
			want:    "127.0.0.1/path/to/something",
			wantErr: false,
		},
		{
			name:    "ipv6",
			reqURL:  "https://[::1]/path/to/something",
			want:    "::1/path/to/something",
			wantErr: false,
		},
		{
			name:    "ipv6 with port",
			reqURL:  "https://[::1]:6962/path/to/something",
			want:    "::1/path/to/something",
			wantErr: false,
		},
		{
			name:    "missing hostname",
			reqURL:  "https://:6962/path/to/something",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := http.NewRequest("GET", tt.reqURL, strings.NewReader("req"))
			if err != nil {
				t.Fatalf("failed to create HTTP request: %v", err)
			}
			got, gotErr := submissionEndpoint(r)
			if gotErr != nil {
				if !tt.wantErr {
					t.Errorf("submissionEndpoint() failed, want no error: %v", gotErr)
				}
				return
			}
			if tt.wantErr {
				t.Fatal("submissionEndpoint() succeeded unexpectedly")
			}
			if got != tt.want {
				t.Errorf("submissionEndpoint() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestReceivedAtOrigin(t *testing.T) {
	tests := []struct {
		name    string
		reqURL  string
		origin  string
		wantErr bool
	}{
		{
			name:    "all good",
			reqURL:  "http://hostname.com/path/to/something",
			origin:  "hostname.com/path/to/something",
			wantErr: false,
		},
		{
			name:    "all good punycode",
			reqURL:  "http://xn--ixaia7diae.com/path/to/something",
			origin:  "τέσσαρα.com/path/to/something",
			wantErr: false,
		},
		{
			name:    "does not match",
			reqURL:  "http://hostname.com/path/to/something",
			origin:  "hostname.com/path/to/something/else",
			wantErr: true,
		},
		{
			name:    "missing hostname",
			reqURL:  "https://:6962/path/to/something",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := http.NewRequest("GET", tt.reqURL, strings.NewReader("req"))
			if err != nil {
				t.Fatalf("failed to create HTTP request: %v", err)
			}
			gotErr := receivedAtOrigin(r, tt.origin)
			if gotErr != nil && !tt.wantErr {
				t.Errorf("receivedAtOrigin() failed, want no error: %v", gotErr)
			} else if gotErr == nil && tt.wantErr {
				t.Errorf("receivedAtOrigin() succeeded, but want error: %v", gotErr)
			}
		})
	}
}

// BenchmarkParseBodyAsJSONChain benchmarks the parsing of the request body.
//
// go test --bench=BenchmarkParseBodyAsJSONChain -run='^$' ./internal/ct -v=1 --benchtime=10s
func BenchmarkParseBodyAsJSONChain(b *testing.B) {
	rawChain := pemsToDERChain(b, []string{testdata.PreCertFromIntermediate, testdata.IntermediateFromRoot, testdata.CACertPEM})
	reqBody := rfc6962.AddChainRequest{
		Chain: rawChain,
	}
	body, err := json.Marshal(reqBody)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.ReportAllocs()
	for b.Loop() {
		r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		_, err := parseBodyAsJSONChain(r)
		if err != nil {
			b.Fatal(err)
		}
	}
}
