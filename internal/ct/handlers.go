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
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/ctonly"
	"github.com/transparency-dev/tesseract/internal/logger"
	"github.com/transparency-dev/tesseract/internal/otel"

	"github.com/transparency-dev/tesseract/internal/types/rfc6962"
	"github.com/transparency-dev/tesseract/internal/types/staticct"
	"github.com/transparency-dev/tesseract/internal/types/tls"
	"github.com/transparency-dev/tesseract/internal/x509util"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/net/idna"
	"golang.org/x/time/rate"
)

const (
	// HTTP content type header
	contentTypeHeader string = "Content-Type"
	// MIME content type for JSON
	contentTypeJSON string = "application/json"
	// The name of the JSON response map key in get-roots responses
	jsonMapKeyCertificates string = "certificates"
	// Not supported by net/http, but commonly used by NGINX.
	ClientClosedRequestStatus     = 499
	ClientClosedRequestStatusText = "Client Closed Request"
)

// entrypointName identifies a CT entrypoint as defined in section 4 of RFC 6962.
type entrypointName = string

// Constants for entrypoint names, as exposed in statistics/logging.
const (
	addChainName    = entrypointName("AddChain")
	addPreChainName = entrypointName("AddPreChain")
	getRootsName    = entrypointName("GetRoots")
)

var (
	// Metrics are all per-log (label "origin"), but may also be
	// per-entrypoint (label "ep") or per-return-code (label "rc").
	once                sync.Once
	knownLogs           metric.Int64Gauge       // origin => value (always 1.0)
	lastSCTIndex        metric.Int64Gauge       // origin => value
	lastSCTTimestamp    metric.Int64Gauge       // origin => value
	reqCounter          metric.Int64Counter     // origin, op => value
	rspCounter          metric.Int64Counter     // origin, op, code => value
	reqDuration         metric.Float64Histogram // origin, op, code => value
	rateLimitedRequests metric.Int64Counter     // origin, reason
	notBeforeAge        metric.Float64Histogram // origin => value
)

// setupMetrics initializes all the exported metrics.
func setupMetrics() {
	// TODO(phboneff): add metrics for chain storage.
	knownLogs = mustCreate(meter.Int64Gauge("tesseract.known_logs",
		metric.WithDescription("Set to 1 for known logs")))

	lastSCTTimestamp = mustCreate(meter.Int64Gauge("tesseract.last_sct.timestamp",
		metric.WithDescription("Time of last SCT since epoch"),
		metric.WithUnit("ms")))

	lastSCTIndex = mustCreate(meter.Int64Gauge("tesseract.last_sct.index",
		metric.WithDescription("Index of last SCT"),
		metric.WithUnit("{entry}")))

	reqCounter = mustCreate(meter.Int64Counter("tesseract.http.request.count",
		metric.WithDescription("CT HTTP requests"),
		metric.WithUnit("{request}")))

	rspCounter = mustCreate(meter.Int64Counter("tesseract.http.response.count",
		metric.WithDescription("CT HTTP responses"),
		metric.WithUnit("{response}")))

	reqDuration = mustCreate(meter.Float64Histogram("tesseract.http.request.duration",
		metric.WithDescription("CT HTTP response duration"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(otel.SubSecondLatencyHistogramBuckets...)))

	notBeforeAge = mustCreate(meter.Float64Histogram("tesseract.notbefore.age",
		metric.WithDescription("Verified submission notBefore age"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(otel.SubmissionAgeHistogramBuckets...)))

	rateLimitedRequests = mustCreate(meter.Int64Counter("tesseract.http.request.ratelimited.count",
		metric.WithDescription("CT HTTP rate-limited requests"),
		metric.WithUnit("{request}")))
}

// entrypoints is a list of entrypoint names as exposed in statistics/logging.
var entrypoints = []entrypointName{addChainName, addPreChainName, getRootsName}

// pathHandlers maps from a path to the relevant AppHandler instance.
type pathHandlers map[string]appHandler

// appHandler connects an HTTP static-ct-api endpoint with log storage.
// It is an implementation of the http.Handler interface.
type appHandler struct {
	log     *log
	opts    *HandlerOptions
	handler func(context.Context, *HandlerOptions, *log, http.ResponseWriter, *http.Request) (int, []attribute.KeyValue, error)
	name    entrypointName
	method  string // http.MethodGet or http.MethodPost
}

// submissionEndpoint returns the endpoint on which a request was received.
// It does not include any port, nor any query string.
func submissionEndpoint(r *http.Request) (string, error) {
	// url.Parse won't work on "example.com:8080" directly.
	// It needs a scheme. So, we add a dummy scheme to
	// trick it into parsing r.Host as the "host" part of a URL.
	u, err := url.Parse("dummy://" + r.Host)
	if err != nil {
		return "", fmt.Errorf("cannot parse Host: %v", err)
	}

	// u.Hostname() splits the host and port, handling IPv4, IPv6, and no-port
	// cases.
	host := u.Hostname()

	// Handle edge case where r.Host might be just ":8080"
	if host == "" {
		return "", fmt.Errorf("r.Host does not include a Hostname: %v", r.Host)
	}

	// Now 'host' is guaranteed to be just the hostname.
	return fmt.Sprintf("%s%s", host, r.URL.Path), nil
}

// receivedAtOrigin returns an error if r was not received on a URL starting with origin.
// If not, it returns nil.
//
// It allows the hostname and origin encodings to differ.
func receivedAtOrigin(r *http.Request, origin string) error {
	ep, err := submissionEndpoint(r)
	if err != nil {
		return fmt.Errorf("cannot extract submission endpoint from request: %v", err)
	}
	if strings.HasPrefix(ep, origin) {
		return nil
	}
	unicodeEP, err1 := idna.ToUnicode(ep)
	if strings.HasPrefix(unicodeEP, origin) {
		return nil
	}
	asciiEP, err2 := idna.ToASCII(ep)
	if strings.HasPrefix(asciiEP, origin) {
		return nil
	}
	if err1 != nil || err2 != nil {
		return errors.Join(err1, err2)
	}
	return fmt.Errorf("received request at %q, which does not start with %q", ep, origin)
}

// ServeHTTP for an AppHandler invokes the underlying handler function, and
// records the outcome of the request in the request log, metrics and span.
func (a appHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	logCtx := a.opts.RequestLog.start(r.Context())
	logCtx, span := tracer.Start(logCtx, fmt.Sprintf("tesseract.ServeHTTP.%s", a.name))
	defer span.End()

	originAttr := originKey.String(a.log.origin)
	operationAttr := operationKey.String(a.name)
	attrs := []attribute.KeyValue{originAttr, operationAttr}

	reqCounter.Add(logCtx, 1, metric.WithAttributes(attrs...))
	startTime := time.Now()
	a.opts.RequestLog.origin(logCtx, a.log.origin)

	var (
		statusCode int
		hattrs     []attribute.KeyValue
		done       bool
	)

	defer func() {
		if !done {
			// serveHTTP panicked: net/http aborts the connection.
			statusCode = http.StatusInternalServerError
		}

		attrs = append(attrs, hattrs...)
		attrs = append(attrs, codeKey.Int(statusCode))
		a.opts.RequestLog.status(logCtx, statusCode)
		logger.DebugExtraContext(logCtx, "handler response", slog.String("origin", a.log.origin), slog.String("name", a.name), slog.Int("status", statusCode))
		rspCounter.Add(logCtx, 1, metric.WithAttributes(attrs...))
		reqDuration.Record(r.Context(), time.Since(startTime).Seconds(), metric.WithAttributes(attrs...))

		span.SetAttributes(codeKey.Int(statusCode))
		if statusCode >= 500 {
			// As per OpenTelemetry semantic conventions, only 5xx are errors on server spans.
			span.SetStatus(codes.Error, http.StatusText(statusCode))
		}
	}()

	var err error
	statusCode, hattrs, err = a.serveHTTP(logCtx, w, r)
	done = true
	if err != nil {
		if statusCode >= http.StatusInternalServerError {
			slog.ErrorContext(logCtx, "handler error", slog.String("origin", a.log.origin), slog.String("name", a.name), slog.Int("status", statusCode), slog.Any("error", err))
		} else {
			slog.DebugContext(logCtx, "client error", slog.String("origin", a.log.origin), slog.String("name", a.name), slog.Int("status", statusCode), slog.Any("error", err))
		}
		span.RecordError(err)

		errorBody := http.StatusText(statusCode)
		if statusCode == ClientClosedRequestStatus {
			errorBody = ClientClosedRequestStatusText
		}
		if !a.opts.MaskInternalErrors || statusCode != http.StatusInternalServerError {
			errorBody += fmt.Sprintf("\n%v", err)
		}
		http.Error(w, errorBody, statusCode)
	}
}

// serveHTTP handles the request, like handlers do: on success, it writes the
// response and returns http.StatusOK. Otherwise, it returns the status code and
// the error to send to the client. It also returns handler specific metric
// attributes.
func (a appHandler) serveHTTP(ctx context.Context, w http.ResponseWriter, r *http.Request) (int, []attribute.KeyValue, error) {
	// Verify that the request was received at an URL starting with the origin, as per https://c2sp.org/static-ct-api.
	// Don't block requests that don't satisfy this to allow for custom proxy configuration, or custom request routing.
	if err := receivedAtOrigin(r, a.log.origin); err != nil {
		slog.WarnContext(ctx, "the request was received on a URL which is not prefixed with the configured origin", slog.String("origin", a.log.origin), slog.String("name", a.name), slog.Any("error", err))
	}

	logger.DebugExtraContext(ctx, "request received", slog.String("origin", a.log.origin), slog.String("method", r.Method), slog.String("url", r.URL.String()), slog.String("name", a.name))
	// TODO(phboneff): add a.Method directly on the handler path and remove this test.
	if r.Method != a.method {
		return http.StatusMethodNotAllowed, nil, fmt.Errorf("method not allowed: %s", r.Method)
	}

	// For GET requests all params come as form encoded so we might as well parse them now.
	// POSTs will decode the raw request body as JSON later.
	if r.Method == http.MethodGet {
		if err := r.ParseForm(); err != nil {
			return http.StatusBadRequest, nil, fmt.Errorf("failed to parse form data: %s", err)
		}
	}

	// impose a deadline on this onward request.
	// TODO(phbnf): fine tune together with deduplication
	ctx, cancel := context.WithTimeout(ctx, a.opts.Deadline)
	defer cancel()

	statusCode, hattrs, err := a.handler(ctx, a.opts, a.log, w, r)
	switch {
	// Report requests that failed because the client closed the connection as
	// such. net/http cancels r.Context() when the client closes the connection,
	// and this propagates down to ctx. Check that:
	//   - err is due to a cancellation. If ctx's deadline was exceeded instead,
	//     err is context.DeadlineExceeded (and r.Context().Err() stays nil), a
	//     server side failure.
	//   - the cancellation comes from r.Context(), not from another context,
	//     e.g. one cancelled when the server shuts down.
	case errors.Is(err, context.Canceled) && errors.Is(r.Context().Err(), context.Canceled):
		return ClientClosedRequestStatus, hattrs, fmt.Errorf("client closed the connection: %w", err)
	case err != nil:
		return statusCode, hattrs, err
	case statusCode != http.StatusOK:
		// For consistency, handlers must return an error with non-200 status codes.
		return http.StatusInternalServerError, hattrs, fmt.Errorf("http handler misbehaved, st: %d", statusCode)
	}
	return http.StatusOK, hattrs, nil
}

// RateLimits knows how to apply configurable rate limits to submissions.
type RateLimits struct {
	notBeforeLimit time.Duration
	notBefore      *rate.Limiter
	dedup          *rate.Limiter
}

// NotBefore configures a rate limit on old certs.
//
// Submissions whose notBefore date is at least as old as age will be subject to the specified number of entries per second.
func (r *RateLimits) NotBefore(age time.Duration, limit float64) {
	r.notBeforeLimit = age
	r.notBefore = rate.NewLimiter(rate.Limit(limit), int(math.Ceil(limit)))
	slog.InfoContext(context.Background(), "Configured NotBefore limiter", slog.Float64("qps", limit), slog.Duration("min_age", age))
}

// Dedup configures a rate limit on entries being deduplicated.
//
// Submissions will be subject to the specified number of entries per second.
func (r *RateLimits) Dedup(limit float64) {
	r.dedup = rate.NewLimiter(rate.Limit(limit), int(math.Ceil(limit)))
	slog.InfoContext(context.Background(), "Configured DedupInFlight limiter", slog.Float64("qps", limit))
}

// AcceptNotBefore returns true if a submission with the provided notBefore time
// should be accepted, and false otherwise.
func (r *RateLimits) AcceptNotBefore(ctx context.Context, notBefore time.Time) bool {
	if r.notBefore != nil {
		if age := time.Since(notBefore); age >= r.notBeforeLimit {
			if r.notBefore.Allow() {
				return true
			}
			rateLimitedRequests.Add(ctx, 1, metric.WithAttributes(rateLimitReasonKey.String("old_cert")))
			return false
		}
	}
	return true
}

// AcceptDedup returns true if a duplicate entry is permitted to be resolved.
func (r *RateLimits) AcceptDedup(ctx context.Context) bool {
	if r.dedup != nil {
		if r.dedup.Allow() {
			return true
		}
		rateLimitedRequests.Add(ctx, 1, metric.WithAttributes(rateLimitReasonKey.String("dedup")))
		return false
	}
	return true
}

// HandlerOptions describes log handlers options.
type HandlerOptions struct {
	// Deadline is a timeout for HTTP requests.
	Deadline time.Duration
	// RequestLog provides structured logging of TesseraCT requests.
	RequestLog requestLog
	// MaskInternalErrors indicates if internal server errors should be masked
	// or returned to the user containing the full error message.
	MaskInternalErrors bool
	// TimeSource indicated the system time and can be injfected for testing.
	// TODO(phbnf): hide inside the log
	TimeSource TimeSource
	// PathPrefix prefixes static-ct-api endpoint paths.
	PathPrefix string
	// RateLimits describes optional rate limits to enforce.
	RateLimits RateLimits
}

func NewPathHandlers(ctx context.Context, opts *HandlerOptions, log *log) pathHandlers {
	once.Do(func() { setupMetrics() })
	knownLogs.Record(ctx, 1, metric.WithAttributes(originKey.String(log.origin)))

	prefix := strings.TrimRight(opts.PathPrefix, "/")
	if prefix != "" && !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}

	// Bind each endpoint to an appHandler instance.
	// TODO(phboneff): try and get rid of PathHandlers and appHandler
	ph := pathHandlers{
		prefix + rfc6962.AddChainPath:    appHandler{opts: opts, log: log, handler: addChain, name: addChainName, method: http.MethodPost},
		prefix + rfc6962.AddPreChainPath: appHandler{opts: opts, log: log, handler: addPreChain, name: addPreChainName, method: http.MethodPost},
		prefix + rfc6962.GetRootsPath:    appHandler{opts: opts, log: log, handler: getRoots, name: getRootsName, method: http.MethodGet},
	}

	return ph
}

// bufferPool holds a pool of bytes.Buffer instances which can be reused across requests to avoid allocs.
var bufferPool = sync.Pool{
	New: func() any {
		return new(bytes.Buffer)
	},
}

// getBuffer returns a bytes.Buffer instance from the bufferPool.
// Callers should return instances to the pool using the returnBuffer func.
func getBuffer() *bytes.Buffer {
	buf := bufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	return buf
}

func returnBuffer(b *bytes.Buffer) {
	bufferPool.Put(b)
}

// parseBodyAsJSONChain tries to extract cert-chain out of request.
func parseBodyAsJSONChain(r *http.Request) (rfc6962.AddChainRequest, error) {
	buf := getBuffer()
	defer returnBuffer(buf)

	ctx := r.Context()
	if _, err := buf.ReadFrom(r.Body); err != nil {
		if mbe, ok := err.(*http.MaxBytesError); ok {
			slog.DebugContext(ctx, "Request body exceeds limit", slog.Int64("limit", mbe.Limit))
			return rfc6962.AddChainRequest{}, fmt.Errorf("certificate chain exceeds %d-byte limit: %w", mbe.Limit, err)
		}
		slog.DebugContext(ctx, "Failed to read request body", slog.Any("error", err))
		return rfc6962.AddChainRequest{}, err
	}

	var req rfc6962.AddChainRequest
	if err := json.Unmarshal(buf.Bytes(), &req); err != nil {
		slog.DebugContext(ctx, "Failed to parse request body", slog.Any("error", err))
		return rfc6962.AddChainRequest{}, err
	}

	// The cert chain is not allowed to be empty. We'll defer other validation for later
	if len(req.Chain) == 0 {
		slog.DebugContext(ctx, "Request chain is empty", slog.String("body", buf.String()))
		return rfc6962.AddChainRequest{}, errors.New("cert chain was empty")
	}

	return req, nil
}

// addChainInternal is called by add-chain and add-pre-chain as the logic involved in
// processing these requests is almost identical
func addChainInternal(ctx context.Context, opts *HandlerOptions, log *log, w http.ResponseWriter, r *http.Request, isPrecert bool) (int, []attribute.KeyValue, error) {
	ctx, span := tracer.Start(ctx, "tesseract.addChainInternal")
	defer span.End()

	var method entrypointName
	if isPrecert {
		method = addPreChainName
	} else {
		method = addChainName
	}

	// Check the contents of the request and convert to slice of certificates.
	addChainReq, err := parseBodyAsJSONChain(r)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return http.StatusRequestEntityTooLarge, nil, fmt.Errorf("%s: %v", log.origin, err)
		}
		return http.StatusBadRequest, nil, fmt.Errorf("%s: failed to parse add-chain body: %s", log.origin, err)
	}
	// Log the DERs now because they might not parse as valid X.509.
	for _, der := range addChainReq.Chain {
		opts.RequestLog.addDERToChain(ctx, der)
	}

	verified, err := log.chainValidator.Validate(addChainReq.Chain, isPrecert)
	if err != nil {
		return http.StatusBadRequest, nil, fmt.Errorf("failed to verify add-chain contents: %s", err)
	}
	for _, cert := range verified.Chain {
		opts.RequestLog.addCertToChain(ctx, cert)
	}

	notBeforeAge.Record(ctx, time.Since(verified.NotBefore).Seconds(), metric.WithAttributes(originKey.String(log.origin)))
	if ok := opts.RateLimits.AcceptNotBefore(ctx, verified.NotBefore); !ok {
		w.Header().Add("Retry-After", strconv.Itoa(rand.IntN(5)+1)) // random retry within [1,6) seconds
		return http.StatusTooManyRequests,
			[]attribute.KeyValue{tooManyRequestsReasonKey.String("rate_limit_old_cert")},
			errors.New(http.StatusText(http.StatusTooManyRequests))
	}

	// Get the current time in the form used throughout RFC6962, namely milliseconds since Unix
	// epoch, and use this throughout.
	nanosPerMilli := int64(time.Millisecond / time.Nanosecond)
	timeMillis := uint64(opts.TimeSource.Now().UnixNano() / nanosPerMilli)

	entry, err := x509util.EntryFromVerified(verified, isPrecert, timeMillis)
	if err != nil {
		return http.StatusBadRequest, nil, fmt.Errorf("failed to build MerkleTreeLeaf: %s", err)
	}
	defer x509util.ReturnEntry(entry) // Return entry to the pool once we're done with it.

	if err := log.storage.AddIssuerChain(ctx, verified.Chain[1:]); err != nil {
		return http.StatusInternalServerError, nil, fmt.Errorf("failed to store issuer chain: %w", err)
	}

	// handleAddError maps Tessera storage and future errors to HTTP responses.
	handleAddError := func(err error, msg string) (int, []attribute.KeyValue, error) {
		// helper function to return a 429
		tooManyRequests := func(reason string) (int, []attribute.KeyValue, error) {
			w.Header().Add("Retry-After", strconv.Itoa(rand.IntN(5)+1)) // random retry within [1,6) seconds
			return http.StatusTooManyRequests, []attribute.KeyValue{tooManyRequestsReasonKey.String(reason)}, errors.New(http.StatusText(http.StatusTooManyRequests))
		}
		switch {
		case errors.Is(err, tessera.ErrEntryTooLarge):
			return http.StatusRequestEntityTooLarge, nil, fmt.Errorf("%s: %w", log.origin, err)
		// Record the fact there was pushback, if any.
		case errors.Is(err, tessera.ErrPushbackAntispam):
			return tooManyRequests("tessera_pushback_antispam")
		case errors.Is(err, tessera.ErrPushbackIntegration):
			return tooManyRequests("tessera_pushback_integration")
		case errors.Is(err, tessera.ErrPushback):
			return tooManyRequests("tessera_pushback_other")
		}
		// If it's not a known error, just flag that it's an errored request to avoid high cardinality of attribute values.
		return http.StatusInternalServerError, nil, fmt.Errorf("%s: %w", msg, err)
	}

	logger.DebugExtraContext(ctx, "storage.Add", slog.String("origin", log.origin), slog.String("method", method))
	future, err := log.storage.Add(ctx, entry)
	if err != nil {
		return handleAddError(err, "couldn't store the leaf")
	}

	index, err := future()
	if err != nil {
		return handleAddError(err, "couldn't resolve tessera future")
	}

	var sctInput rfc6962.CertificateTimestamp
	if index.IsDup {
		if ok := opts.RateLimits.AcceptDedup(ctx); !ok {
			w.Header().Add("Retry-After", strconv.Itoa(rand.IntN(5)+1)) // random retry within [1,6) seconds
			return http.StatusTooManyRequests, []attribute.KeyValue{duplicateKey.Bool(index.IsDup), tooManyRequestsReasonKey.String("rate_limit_dedup")}, errors.New(http.StatusText(http.StatusTooManyRequests))
		}
		var err error
		sctInput, err = log.storage.DedupFuture(ctx, future)
		if err != nil {
			return http.StatusInternalServerError, []attribute.KeyValue{duplicateKey.Bool(index.IsDup)}, fmt.Errorf("could not resolve duplicate: %w", err)
		}
		if err := sctMatchesEntry(sctInput, *entry, index.Index); err != nil {
			return http.StatusInternalServerError, []attribute.KeyValue{duplicateKey.Bool(index.IsDup)}, fmt.Errorf("deduplicated entry in storage does not match submitted entry: %v", err)
		}
	} else {
		var err error
		// Build the full leaf at index like Tessera will do, then construct the SCT from it.
		leafBytes := entry.MerkleTreeLeaf(index.Index)
		sctInput, err = staticct.ExtractCertificateTimestampFromLeaf(leafBytes)
		if err != nil {
			return http.StatusInternalServerError, nil, fmt.Errorf("failed to extract SCT input from leaf: %v", err)
		}
	}
	sct, err := log.signSCT(sctInput)
	if err != nil {
		return http.StatusInternalServerError, nil, fmt.Errorf("failed to generate SCT: %s", err)
	}
	sctBytes, err := tls.Marshal(*sct)
	if err != nil {
		return http.StatusInternalServerError, nil, fmt.Errorf("failed to marshall SCT: %s", err)
	}
	// We could possibly fail to issue the SCT after this but it's v. unlikely.
	opts.RequestLog.issueSCT(ctx, sctBytes)
	err = marshalAndWriteAddChainResponse(sct, w)
	if err != nil {
		// reason is logged and http status is already set
		return http.StatusInternalServerError, nil, fmt.Errorf("failed to write response: %s", err)
	}
	logger.DebugExtraContext(ctx, "SCT issued", slog.String("origin", log.origin), slog.String("method", method))
	if !index.IsDup {
		lastSCTTimestamp.Record(ctx, otel.Clamp64(sct.Timestamp), metric.WithAttributes(originKey.String(log.origin)))
		lastSCTIndex.Record(ctx, otel.Clamp64(index.Index), metric.WithAttributes(originKey.String(log.origin)))
	}

	return http.StatusOK, []attribute.KeyValue{duplicateKey.Bool(index.IsDup)}, nil
}

// sctMatchesEntry checks that sctInput fields match with an entry.
// It checks for all the sctInput fields, except for the timestamp which might
// not be set in the entry yet.
func sctMatchesEntry(sct rfc6962.CertificateTimestamp, e ctonly.Entry, idx uint64) error {
	extractedIdx, err := staticct.ParseCTExtensionsBytes(sct.Extensions)
	if err != nil {
		return fmt.Errorf("ParseCTExtensionsBytes: %v", err)
	}
	if extractedIdx != idx {
		return fmt.Errorf("index mismatch: stored=%d, expected=%d", extractedIdx, idx)
	}
	isPrecert := sct.EntryType == rfc6962.PrecertLogEntryType
	if isPrecert != e.IsPrecert {
		return fmt.Errorf("isPrecert mismatch: sct.IsPrecert=%v, e.IsPrecert=%v", isPrecert, e.IsPrecert)
	}
	var sctCert []byte
	if isPrecert {
		if sct.PrecertEntry == nil {
			return errors.New("sct.PrecertEntry is nil")
		}
		sctCert = sct.PrecertEntry.TBSCertificate
		if !bytes.Equal(sct.PrecertEntry.IssuerKeyHash[:], e.IssuerKeyHash) {
			return fmt.Errorf("issuerKeyHash mismatch: stored=issuer/%x != submitted=issuer/%x", sct.PrecertEntry.IssuerKeyHash[:], e.IssuerKeyHash)
		}
	} else {
		if sct.X509Entry == nil {
			return errors.New("sct.X509Entry is nil")
		}
		sctCert = sct.X509Entry.Data
	}
	if !bytes.Equal(sctCert, e.Certificate) {
		return fmt.Errorf("certificate mismatch: stored(len=%d, sha256=%x) != submitted(len=%d, sha256=%x)", len(sctCert), sha256.Sum256(sctCert), len(e.Certificate), sha256.Sum256(e.Certificate))
	}
	return nil
}

func addChain(ctx context.Context, opts *HandlerOptions, log *log, w http.ResponseWriter, r *http.Request) (int, []attribute.KeyValue, error) {
	ctx, span := tracer.Start(ctx, "tesseract.addChain")
	defer span.End()

	return addChainInternal(ctx, opts, log, w, r, false)
}

func addPreChain(ctx context.Context, opts *HandlerOptions, log *log, w http.ResponseWriter, r *http.Request) (int, []attribute.KeyValue, error) {
	ctx, span := tracer.Start(ctx, "tesseract.addPreChain")
	defer span.End()

	return addChainInternal(ctx, opts, log, w, r, true)
}

func getRoots(ctx context.Context, opts *HandlerOptions, log *log, w http.ResponseWriter, _ *http.Request) (int, []attribute.KeyValue, error) {
	_, span := tracer.Start(ctx, "tesseract.getRoots")
	defer span.End()

	// TODO(phbnf): precompute the answer
	rawCerts := log.chainValidator.Roots()
	if rawCerts == nil {
		rawCerts = [][]byte{}
	}

	jsonMap := make(map[string]any)
	jsonMap[jsonMapKeyCertificates] = rawCerts
	enc := json.NewEncoder(w)
	err := enc.Encode(jsonMap)
	if err != nil {
		slog.WarnContext(ctx, "get_roots failed", slog.String("origin", log.origin), slog.Any("error", err))
		return http.StatusInternalServerError, nil, fmt.Errorf("get-roots failed with: %s", err)
	}

	return http.StatusOK, nil, nil
}

// marshalAndWriteAddChainResponse is used by add-chain and add-pre-chain to create and write
// the JSON response to the client
func marshalAndWriteAddChainResponse(sct *rfc6962.SignedCertificateTimestamp, w http.ResponseWriter) error {
	sig, err := tls.Marshal(sct.Signature)
	if err != nil {
		return fmt.Errorf("failed to marshal signature: %s", err)
	}

	rsp := rfc6962.AddChainResponse{
		SCTVersion: sct.SCTVersion,
		Timestamp:  sct.Timestamp,
		ID:         sct.LogID.KeyID[:],
		Extensions: base64.StdEncoding.EncodeToString(sct.Extensions),
		Signature:  sig,
	}

	w.Header().Set(contentTypeHeader, contentTypeJSON)
	if err := json.NewEncoder(w).Encode(&rsp); err != nil {
		return fmt.Errorf("failed to marshal and write add-chain response: %s", err)
	}

	return nil
}
