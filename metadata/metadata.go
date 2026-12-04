// Copyright 2026 Google LLC. All Rights Reserved.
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

// Package metadata parses, validates, and marshals Certificate Transparency log
// metadata JSON documents conforming to Chrome's CT Log Metadata v2 schema:
// https://googlechrome.github.io/CertificateTransparency/log_schema_v2.json
package metadata

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// FileName is the conventional filename for a log_schema_v2 metadata document.
	FileName = "log.v2.json"

	// SchemaURL is the canonical URI of Chrome's CT Log Metadata v2 JSON Schema.
	SchemaURL = "https://googlechrome.github.io/CertificateTransparency/log_schema_v2.json"
)

// LogSpec identifies the protocol implemented by a CT log.
type LogSpec string

const (
	// LogSpecRFC6962 identifies logs implementing RFC 6962.
	LogSpecRFC6962 LogSpec = "rfc6962"
	// LogSpecStaticCTAPI identifies logs implementing the C2SP Static CT API.
	LogSpecStaticCTAPI LogSpec = "static-ct-api"
)

// IntendedUse declares the operator's intended use for a CT log.
type IntendedUse string

const (
	// IntendedUseProduction marks logs eligible for inclusion in CT programs.
	IntendedUseProduction IntendedUse = "production"
	// IntendedUseTest marks logs for operator or ecosystem testing.
	IntendedUseTest IntendedUse = "test"
	// IntendedUseDecommissioned marks logs permanently shut down by the operator.
	IntendedUseDecommissioned IntendedUse = "decommissioned"
)

func (u IntendedUse) valid() bool {
	return u == IntendedUseProduction || u == IntendedUseTest || u == IntendedUseDecommissioned
}

// Status reflects the operator's intended operational status of a CT log.
type Status string

const (
	// StatusActive indicates the log is accepting submissions and serving data.
	StatusActive Status = "active"
	// StatusReadOnly indicates submissions are closed while monitoring/tile endpoints remain available.
	StatusReadOnly Status = "readonly"
	// StatusInactive indicates all endpoints are offline.
	StatusInactive Status = "inactive"
)

func (s Status) valid() bool {
	return s == StatusActive || s == StatusReadOnly || s == StatusInactive
}

// Log represents a CT log metadata document conforming to Chrome's log_schema_v2.json.
type Log struct {
	// Schema is the JSON Schema URI. Marshal defaults it to SchemaURL when empty.
	Schema string `json:"$schema,omitzero"`
	// LogID is the base64-encoded SHA-256 hash of the DER SubjectPublicKeyInfo.
	LogID string `json:"log_id"`
	// Key is the base64-encoded DER SubjectPublicKeyInfo public key of the log.
	Key string `json:"key"`
	// FriendlyName is a human-readable name for the log.
	FriendlyName string `json:"friendly_name"`
	// LogSpec is the protocol implemented by the log ("rfc6962" or "static-ct-api").
	LogSpec LogSpec `json:"log_spec"`
	// Endpoint is the log endpoint for rfc6962 logs.
	Endpoint *Endpoint `json:"endpoint,omitzero"`
	// SubmissionEndpoint is the submission endpoint for static-ct-api logs.
	SubmissionEndpoint *Endpoint `json:"submission_endpoint,omitzero"`
	// MonitoringEndpoint is the monitoring endpoint for static-ct-api logs.
	MonitoringEndpoint *Endpoint `json:"monitoring_endpoint,omitzero"`
	// MMDSeconds is the Maximum Merge Delay in seconds (>= 0).
	MMDSeconds int `json:"mmd_seconds"`
	// IntendedUse declares the operator's intended use for the log.
	IntendedUse IntendedUse `json:"intended_use"`
	// TLSOnly reports whether the log only accepts certificates with the ServerAuth EKU.
	TLSOnly bool `json:"tls_only,omitzero"`
	// TemporalInterval is the [StartInclusive, EndExclusive) certificate NotAfter window.
	TemporalInterval *TemporalInterval `json:"temporal_interval"`
	// Status is the operator's intended operational status for the log.
	Status Status `json:"status"`
	// StatusTimestamp is the time when Status was last set.
	StatusTimestamp time.Time `json:"status_timestamp"`
	// PlannedChanges lists scheduled future status transitions in chronological order.
	PlannedChanges []PlannedChange `json:"planned_changes,omitempty"`
	// FinalTreeHead is the final tree state of a non-active log.
	FinalTreeHead *FinalTreeHead `json:"final_tree_head,omitzero"`
	// LogSoftware describes the software powering the log.
	LogSoftware *LogSoftware `json:"log_software,omitzero"`
}

// Endpoint describes a log endpoint.
type Endpoint struct {
	// URL is the base HTTPS URL for the endpoint.
	URL string `json:"url"`
}

// TemporalInterval defines the [StartInclusive, EndExclusive) certificate NotAfter window.
type TemporalInterval struct {
	// StartInclusive is the inclusive lower bound of accepted certificate NotAfter dates.
	StartInclusive time.Time `json:"start_inclusive"`
	// EndExclusive is the exclusive upper bound of accepted certificate NotAfter dates.
	EndExclusive time.Time `json:"end_exclusive"`
}

// PlannedChange describes a scheduled future status transition for the log.
type PlannedChange struct {
	// NewStatus is the target operational status taking effect at EffectiveDate.
	NewStatus Status `json:"new_status"`
	// EffectiveDate is the time when NewStatus is scheduled to take effect.
	EffectiveDate time.Time `json:"effective_date"`
	// Comment is an optional note explaining the planned transition.
	Comment string `json:"comment,omitzero"`
}

// FinalTreeHead describes the final tree state of a non-active log.
type FinalTreeHead struct {
	// SHA256RootHash is the base64-encoded 32-byte SHA-256 Merkle tree root hash.
	SHA256RootHash string `json:"sha256_root_hash"`
	// TreeSize is the number of entries in the final log tree (>= 0).
	TreeSize int64 `json:"tree_size"`
}

// LogSoftware describes the software powering the log.
type LogSoftware struct {
	// Name is the software name (for example, "TesseraCT").
	Name string `json:"name"`
	// Version is an optional software version string.
	Version string `json:"version,omitzero"`
}

// KeyFromDER validates DER-encoded SubjectPublicKeyInfo bytes and returns
// the base64-encoded key and log_id (SHA-256 of the DER bytes).
func KeyFromDER(der []byte) (key, logID string, err error) {
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return "", "", fmt.Errorf("parse PKIX public key: %v", err)
	}
	sum := sha256.Sum256(der)
	return base64.StdEncoding.EncodeToString(der), base64.StdEncoding.EncodeToString(sum[:]), nil
}

// KeyFromPublicKey encodes pub as DER SubjectPublicKeyInfo and returns
// the base64-encoded key and log_id.
func KeyFromPublicKey(pub crypto.PublicKey) (key, logID string, err error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("marshal PKIX public key: %v", err)
	}
	return KeyFromDER(der)
}

// KeyFromPEM decodes a PEM-encoded "PUBLIC KEY" block and returns
// the base64-encoded key and log_id.
func KeyFromPEM(pemBytes []byte) (key, logID string, err error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", "", errors.New("decode public key PEM: no PEM block found")
	}
	if block.Type != "PUBLIC KEY" {
		return "", "", fmt.Errorf("unsupported PEM block type %q, want %q", block.Type, "PUBLIC KEY")
	}
	return KeyFromDER(block.Bytes)
}

// SetPublicKeyDER populates Key and LogID from DER-encoded SubjectPublicKeyInfo bytes.
func (l *Log) SetPublicKeyDER(der []byte) error {
	key, logID, err := KeyFromDER(der)
	if err != nil {
		return err
	}
	l.Key, l.LogID = key, logID
	return nil
}

// SetPublicKey populates Key and LogID from pub.
func (l *Log) SetPublicKey(pub crypto.PublicKey) error {
	key, logID, err := KeyFromPublicKey(pub)
	if err != nil {
		return err
	}
	l.Key, l.LogID = key, logID
	return nil
}

// SetPublicKeyPEM populates Key and LogID from a PEM-encoded "PUBLIC KEY".
func (l *Log) SetPublicKeyPEM(pemBytes []byte) error {
	key, logID, err := KeyFromPEM(pemBytes)
	if err != nil {
		return err
	}
	l.Key, l.LogID = key, logID
	return nil
}

// Marshal validates l, defaults $schema to SchemaURL if empty, and returns
// pretty-printed JSON ending with a trailing newline. Marshal does not mutate l.
func (l *Log) Marshal() ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	out := *l
	out.Schema = cmp.Or(out.Schema, SchemaURL)
	data, err := json.Marshal(&out, jsontext.WithIndent("  "))
	if err != nil {
		return nil, fmt.Errorf("encode log metadata JSON: %v", err)
	}
	return append(data, '\n'), nil
}

// Parse decodes and validates a CT log metadata JSON document.
func Parse(data []byte) (*Log, error) {
	// Embed Log so all other fields decode into raw.Log, while shadowing the three
	// fields where "omitted" and "present with Go's zero value" have different
	// schema validity:
	//   - $schema: omitted is valid, "" is invalid.
	//   - mmd_seconds and final_tree_head.tree_size: 0 is valid, omitted is invalid.
	var raw struct {
		Log
		Schema        *string `json:"$schema"`
		MMDSeconds    *int    `json:"mmd_seconds"`
		FinalTreeHead *struct {
			FinalTreeHead
			TreeSize *int64 `json:"tree_size"`
		} `json:"final_tree_head"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode log metadata JSON: %v", err)
	}

	l := raw.Log
	var errs []error
	if raw.Schema != nil {
		l.Schema = *raw.Schema
		if *raw.Schema == "" {
			errs = append(errs, errors.New("$schema: URL is required"))
		}
	}
	if raw.MMDSeconds == nil {
		errs = append(errs, errors.New("mmd_seconds is required"))
	} else {
		l.MMDSeconds = *raw.MMDSeconds
	}
	if raw.FinalTreeHead != nil {
		fth := raw.FinalTreeHead.FinalTreeHead
		if raw.FinalTreeHead.TreeSize == nil {
			errs = append(errs, errors.New("final_tree_head.tree_size is required"))
		} else {
			fth.TreeSize = *raw.FinalTreeHead.TreeSize
		}
		l.FinalTreeHead = &fth
	}

	if err := errors.Join(append(errs, l.Validate())...); err != nil {
		return nil, err
	}
	return &l, nil
}

// Validate checks that l conforms to log_schema_v2.json.
func (l *Log) Validate() error {
	var errs []error
	if l.Schema != "" {
		if err := validateURL(l.Schema, true); err != nil {
			errs = append(errs, fmt.Errorf("$schema: %v", err))
		}
	}
	if strings.TrimSpace(l.FriendlyName) == "" {
		errs = append(errs, errors.New("friendly_name is required"))
	}
	if l.MMDSeconds < 0 {
		errs = append(errs, fmt.Errorf("mmd_seconds must be >= 0, got %d", l.MMDSeconds))
	}
	if !l.IntendedUse.valid() {
		errs = append(errs, fmt.Errorf("intended_use: invalid value %q", l.IntendedUse))
	}
	if !l.Status.valid() {
		errs = append(errs, fmt.Errorf("status: invalid value %q", l.Status))
	}
	if l.IntendedUse == IntendedUseDecommissioned && l.Status == StatusActive {
		errs = append(errs, errors.New("status must not be active when intended_use is decommissioned"))
	}
	if l.StatusTimestamp.IsZero() {
		errs = append(errs, errors.New("status_timestamp is required"))
	}
	if l.LogSoftware != nil && strings.TrimSpace(l.LogSoftware.Name) == "" {
		errs = append(errs, errors.New("log_software.name is required"))
	}
	errs = append(errs,
		l.validateKeyAndID(),
		l.validateEndpoints(),
		l.validateTemporalInterval(),
		l.validatePlannedChanges(),
		l.validateFinalTreeHead(),
	)
	return errors.Join(errs...)
}

func (l *Log) validateKeyAndID() error {
	if l.Key == "" {
		return errors.New("key is required")
	}
	der, err := base64.StdEncoding.DecodeString(l.Key)
	if err != nil {
		return fmt.Errorf("key: %v", err)
	}
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return fmt.Errorf("key: parse PKIX public key: %v", err)
	}
	id, err := decodeSHA256("log_id", l.LogID)
	if err != nil {
		return err
	}
	want := sha256.Sum256(der)
	if !bytes.Equal(id, want[:]) {
		return fmt.Errorf("log_id %q does not match SHA-256 of key (%q)", l.LogID, base64.StdEncoding.EncodeToString(want[:]))
	}
	return nil
}

func decodeSHA256(field, s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("%s is required", field)
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", field, err)
	}
	if len(raw) != sha256.Size {
		return nil, fmt.Errorf("%s: decoded length is %d bytes, want %d", field, len(raw), sha256.Size)
	}
	return raw, nil
}

func validateEndpoint(field string, ep *Endpoint, spec LogSpec) error {
	if ep == nil {
		return fmt.Errorf("%s is required when log_spec is %s", field, spec)
	}
	if err := validateURL(ep.URL, false); err != nil {
		return fmt.Errorf("%s.url: %v", field, err)
	}
	return nil
}

func (l *Log) validateEndpoints() error {
	var errs []error
	switch l.LogSpec {
	case LogSpecRFC6962:
		errs = append(errs, validateEndpoint("endpoint", l.Endpoint, LogSpecRFC6962))
		if l.SubmissionEndpoint != nil {
			errs = append(errs, errors.New("submission_endpoint must not be set when log_spec is rfc6962"))
		}
		if l.MonitoringEndpoint != nil {
			errs = append(errs, errors.New("monitoring_endpoint must not be set when log_spec is rfc6962"))
		}
	case LogSpecStaticCTAPI:
		errs = append(errs,
			validateEndpoint("submission_endpoint", l.SubmissionEndpoint, LogSpecStaticCTAPI),
			validateEndpoint("monitoring_endpoint", l.MonitoringEndpoint, LogSpecStaticCTAPI),
		)
		if l.Endpoint != nil {
			errs = append(errs, errors.New("endpoint must not be set when log_spec is static-ct-api"))
		}
	default:
		return fmt.Errorf("log_spec: invalid value %q", l.LogSpec)
	}
	return errors.Join(errs...)
}

func (l *Log) validateTemporalInterval() error {
	ti := l.TemporalInterval
	if ti == nil {
		return errors.New("temporal_interval is required")
	}
	if ti.StartInclusive.IsZero() {
		return errors.New("temporal_interval.start_inclusive is required")
	}
	if ti.EndExclusive.IsZero() {
		return errors.New("temporal_interval.end_exclusive is required")
	}
	if !ti.StartInclusive.Before(ti.EndExclusive) {
		return fmt.Errorf("temporal_interval.start_inclusive (%s) must be before end_exclusive (%s)",
			ti.StartInclusive.Format(time.RFC3339Nano), ti.EndExclusive.Format(time.RFC3339Nano))
	}
	return nil
}

func (l *Log) validatePlannedChanges() error {
	var errs []error
	prevStatus := l.Status
	prevDate, prevDesc := l.StatusTimestamp, "status_timestamp"
	for i, pc := range l.PlannedChanges {
		switch {
		case !pc.NewStatus.valid():
			errs = append(errs, fmt.Errorf("planned_changes[%d].new_status: invalid value %q", i, pc.NewStatus))
		case l.IntendedUse == IntendedUseDecommissioned && pc.NewStatus == StatusActive:
			errs = append(errs, fmt.Errorf("planned_changes[%d].new_status must not be active when intended_use is decommissioned", i))
		case pc.NewStatus == prevStatus:
			errs = append(errs, fmt.Errorf("planned_changes[%d].new_status (%q) must differ from previous status", i, pc.NewStatus))
		}
		prevStatus = pc.NewStatus

		if pc.EffectiveDate.IsZero() {
			errs = append(errs, fmt.Errorf("planned_changes[%d].effective_date is required", i))
			continue
		}
		if !prevDate.IsZero() && !pc.EffectiveDate.After(prevDate) {
			errs = append(errs, fmt.Errorf("planned_changes[%d].effective_date (%s) must be after %s (%s)",
				i, pc.EffectiveDate.Format(time.RFC3339Nano), prevDesc, prevDate.Format(time.RFC3339Nano)))
			continue
		}
		prevDate, prevDesc = pc.EffectiveDate, fmt.Sprintf("planned_changes[%d].effective_date", i)
	}
	return errors.Join(errs...)
}

func (l *Log) validateFinalTreeHead() error {
	if l.FinalTreeHead == nil {
		return nil
	}
	var errs []error
	if l.Status == StatusActive {
		errs = append(errs, errors.New("final_tree_head must not be set when status is active"))
	}
	if _, err := decodeSHA256("final_tree_head.sha256_root_hash", l.FinalTreeHead.SHA256RootHash); err != nil {
		errs = append(errs, err)
	}
	if l.FinalTreeHead.TreeSize < 0 {
		errs = append(errs, fmt.Errorf("final_tree_head.tree_size must be >= 0, got %d", l.FinalTreeHead.TreeSize))
	}
	return errors.Join(errs...)
}

func validateURL(raw string, allowHTTP bool) error {
	if raw == "" {
		return errors.New("URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %v", err)
	}
	if u.Scheme != "https" && (!allowHTTP || u.Scheme != "http") {
		return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("URL host is required")
	}
	return nil
}
