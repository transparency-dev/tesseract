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

package metadata_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/transparency-dev/tesseract/metadata"
)

const (
	// Real public key and log ID for Google's CoachAndHorses2026h1 staging log (from README.md).
	coachAndHorsesKey   = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECHOhXfvYgTcu+Fnl7M7niFj3FgqWlQpXUSWUDw2KAaJXvhGxdJTtmyciN5rWTiDtpeNENVmsUTHFS4XQgeRE0g=="
	coachAndHorsesLogID = "Ida8pGWG3oR5BIvzeNP2lqX0zFFs73zy2H/15xN0Ht0="
)

func validStaticCTLog() *metadata.Log {
	return &metadata.Log{
		LogID:              coachAndHorsesLogID,
		Key:                coachAndHorsesKey,
		FriendlyName:       "Google staging 'coachandhorses2026h1' log",
		LogSpec:            metadata.LogSpecStaticCTAPI,
		SubmissionEndpoint: &metadata.Endpoint{URL: "https://coachandhorses2026h1.staging.certificate.transparency.goog/"},
		MonitoringEndpoint: &metadata.Endpoint{URL: "https://storage.googleapis.com/coachandhorses2026h1.staging.certificate.transparency.goog/"},
		MMDSeconds:         60,
		IntendedUse:        metadata.IntendedUseTest,
		TLSOnly:            true,
		TemporalInterval: &metadata.TemporalInterval{
			StartInclusive: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			EndExclusive:   time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC),
		},
		Status:          metadata.StatusActive,
		StatusTimestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		LogSoftware:     &metadata.LogSoftware{Name: "TesseraCT"},
	}
}

func validRootHash() string {
	sum := sha256.Sum256([]byte("final-tree-root"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func TestKeyHelpers(t *testing.T) {
	der, err := base64.StdEncoding.DecodeString(coachAndHorsesKey)
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	t.Run("real vector DER, PEM, and crypto.PublicKey", func(t *testing.T) {
		gotKey, gotID, err := metadata.KeyFromDER(der)
		if err != nil {
			t.Fatalf("KeyFromDER: %v", err)
		}
		if gotKey != coachAndHorsesKey || gotID != coachAndHorsesLogID {
			t.Fatalf("KeyFromDER = (%q, %q), want (%q, %q)", gotKey, gotID, coachAndHorsesKey, coachAndHorsesLogID)
		}

		for _, tc := range []struct {
			name string
			set  func(*metadata.Log) error
		}{
			{"SetPublicKeyDER", func(l *metadata.Log) error { return l.SetPublicKeyDER(der) }},
			{"SetPublicKeyPEM", func(l *metadata.Log) error { return l.SetPublicKeyPEM(pubPEM) }},
			{"SetPublicKey", func(l *metadata.Log) error { return l.SetPublicKey(pub) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var l metadata.Log
				if err := tc.set(&l); err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				if l.Key != coachAndHorsesKey || l.LogID != coachAndHorsesLogID {
					t.Fatalf("%s = (%q, %q), want (%q, %q)", tc.name, l.Key, l.LogID, coachAndHorsesKey, coachAndHorsesLogID)
				}
			})
		}
	})

	t.Run("ECDSA and Ed25519 keys", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		if _, _, err := metadata.KeyFromPublicKey(&ecKey.PublicKey); err != nil {
			t.Fatalf("KeyFromPublicKey(ECDSA): %v", err)
		}

		edPub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		if _, _, err := metadata.KeyFromPublicKey(edPub); err != nil {
			t.Fatalf("KeyFromPublicKey(Ed25519): %v", err)
		}
	})

	t.Run("invalid key inputs", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			fn   func() error
		}{
			{"SetPublicKeyDER(nil)", func() error { return (&metadata.Log{}).SetPublicKeyDER(nil) }},
			{"KeyFromDER(invalid)", func() error { _, _, err := metadata.KeyFromDER([]byte("not-der")); return err }},
			{"SetPublicKey(nil)", func() error { return (&metadata.Log{}).SetPublicKey(nil) }},
			{"SetPublicKeyPEM(empty)", func() error { return (&metadata.Log{}).SetPublicKeyPEM(nil) }},
			{"KeyFromPEM(wrong type)", func() error {
				_, _, err := metadata.KeyFromPEM(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
				return err
			}},
			{"KeyFromPEM(bad DER)", func() error {
				_, _, err := metadata.KeyFromPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("bad")}))
				return err
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if err := tc.fn(); err == nil {
					t.Errorf("%s = nil, want error", tc.name)
				}
			})
		}
	})
}

func TestMarshalAndParseRoundTrip(t *testing.T) {
	t.Run("static-ct-api active log", func(t *testing.T) {
		orig := validStaticCTLog()
		orig.FriendlyName = "Google & Friends <Staging> 'coachandhorses2026h1'"
		orig.PlannedChanges = []metadata.PlannedChange{
			{
				NewStatus:     metadata.StatusReadOnly,
				EffectiveDate: time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC),
				Comment:       "Close submissions after window & move to readonly",
			},
			{
				NewStatus:     metadata.StatusInactive,
				EffectiveDate: time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC),
			},
		}

		data, err := orig.Marshal()
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		if orig.Schema != "" {
			t.Errorf("Marshal mutated orig.Schema to %q", orig.Schema)
		}

		s := string(data)
		if !strings.HasSuffix(s, "\n") || strings.HasSuffix(s, "\n\n") {
			t.Errorf("Marshal output should end with one newline:\n%s", s)
		}
		if !strings.Contains(s, `"$schema": "`+metadata.SchemaURL+`"`) {
			t.Errorf("Marshal output missing default $schema:\n%s", s)
		}
		if strings.Contains(s, `\u0026`) || strings.Contains(s, `\u003c`) {
			t.Errorf("Marshal escaped HTML characters:\n%s", s)
		}
		if strings.Contains(s, `"version"`) {
			t.Errorf("Marshal included empty log_software.version:\n%s", s)
		}

		parsed, err := metadata.Parse(data)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		want := *orig
		want.Schema = metadata.SchemaURL
		if diff := cmp.Diff(&want, parsed); diff != "" {
			t.Errorf("Parse(Marshal(log)) mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("rfc6962 log with zero MMD and tls_only omitted", func(t *testing.T) {
		l := validStaticCTLog()
		l.LogSpec = metadata.LogSpecRFC6962
		l.Endpoint = &metadata.Endpoint{URL: "https://ct.example.com/log/"}
		l.SubmissionEndpoint = nil
		l.MonitoringEndpoint = nil
		l.MMDSeconds = 0
		l.TLSOnly = false
		l.LogSoftware = nil

		data, err := l.Marshal()
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		if !strings.Contains(string(data), `"mmd_seconds": 0`) {
			t.Errorf("Marshal omitted zero mmd_seconds:\n%s", data)
		}
		if strings.Contains(string(data), `"tls_only"`) {
			t.Errorf("Marshal emitted false tls_only:\n%s", data)
		}

		parsed, err := metadata.Parse(data)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if parsed.MMDSeconds != 0 || parsed.TLSOnly {
			t.Errorf("got MMDSeconds=%d TLSOnly=%v, want 0, false", parsed.MMDSeconds, parsed.TLSOnly)
		}
	})

	t.Run("decommissioned readonly log with final_tree_head", func(t *testing.T) {
		l := validStaticCTLog()
		l.IntendedUse = metadata.IntendedUseDecommissioned
		l.Status = metadata.StatusReadOnly
		l.FinalTreeHead = &metadata.FinalTreeHead{
			SHA256RootHash: validRootHash(),
			TreeSize:       0,
		}
		l.PlannedChanges = []metadata.PlannedChange{
			{
				NewStatus:     metadata.StatusInactive,
				EffectiveDate: l.StatusTimestamp.Add(365 * 24 * time.Hour),
			},
		}

		data, err := l.Marshal()
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		parsed, err := metadata.Parse(data)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if parsed.FinalTreeHead == nil || parsed.FinalTreeHead.TreeSize != 0 {
			t.Errorf("got FinalTreeHead=%+v, want TreeSize=0", parsed.FinalTreeHead)
		}
	})

	t.Run("pre-announced inactive shard lifecycle", func(t *testing.T) {
		l := validStaticCTLog()
		l.IntendedUse = metadata.IntendedUseProduction
		l.Status = metadata.StatusInactive
		l.StatusTimestamp = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		l.PlannedChanges = []metadata.PlannedChange{
			{NewStatus: metadata.StatusActive, EffectiveDate: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
			{NewStatus: metadata.StatusReadOnly, EffectiveDate: time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)},
			{NewStatus: metadata.StatusInactive, EffectiveDate: time.Date(2028, 7, 1, 0, 0, 0, 0, time.UTC)},
		}

		if _, err := l.Marshal(); err != nil {
			t.Fatalf("Marshal: %v", err)
		}
	})

	t.Run("http schema URI allowed", func(t *testing.T) {
		l := validStaticCTLog()
		l.Schema = "http://example.com/log_schema_v2.json"

		data, err := l.Marshal()
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		parsed, err := metadata.Parse(data)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if parsed.Schema != l.Schema {
			t.Errorf("parsed.Schema = %q, want %q", parsed.Schema, l.Schema)
		}
	})
}

func TestValidateErrors(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*metadata.Log)
		wantErr string
	}{
		{
			name:    "invalid schema URI scheme",
			mutate:  func(l *metadata.Log) { l.Schema = "ftp://example.com/schema.json" },
			wantErr: "$schema: unsupported URL scheme",
		},
		{
			name:    "missing key",
			mutate:  func(l *metadata.Log) { l.Key = "" },
			wantErr: "key is required",
		},
		{
			name:    "invalid base64 key",
			mutate:  func(l *metadata.Log) { l.Key = "not!base64" },
			wantErr: "key:",
		},
		{
			name:    "key is not PKIX DER",
			mutate:  func(l *metadata.Log) { l.Key = base64.StdEncoding.EncodeToString([]byte("not-a-key")) },
			wantErr: "parse PKIX public key",
		},
		{
			name:    "missing log_id",
			mutate:  func(l *metadata.Log) { l.LogID = "" },
			wantErr: "log_id is required",
		},
		{
			name:    "wrong length log_id",
			mutate:  func(l *metadata.Log) { l.LogID = base64.StdEncoding.EncodeToString([]byte("short")) },
			wantErr: "decoded length is 5 bytes",
		},
		{
			name:    "log_id mismatch with key",
			mutate:  func(l *metadata.Log) { l.LogID = validRootHash() },
			wantErr: "does not match SHA-256 of key",
		},
		{
			name:    "missing friendly_name",
			mutate:  func(l *metadata.Log) { l.FriendlyName = "   " },
			wantErr: "friendly_name is required",
		},
		{
			name:    "invalid log_spec",
			mutate:  func(l *metadata.Log) { l.LogSpec = "static-ct" },
			wantErr: "log_spec: invalid value",
		},
		{
			name:    "static-ct-api missing submission_endpoint",
			mutate:  func(l *metadata.Log) { l.SubmissionEndpoint = nil },
			wantErr: "submission_endpoint is required",
		},
		{
			name:    "static-ct-api missing monitoring_endpoint",
			mutate:  func(l *metadata.Log) { l.MonitoringEndpoint = nil },
			wantErr: "monitoring_endpoint is required",
		},
		{
			name:    "static-ct-api with rfc6962 endpoint",
			mutate:  func(l *metadata.Log) { l.Endpoint = &metadata.Endpoint{URL: "https://example.com/"} },
			wantErr: "endpoint must not be set",
		},
		{
			name: "rfc6962 missing endpoint",
			mutate: func(l *metadata.Log) {
				l.LogSpec = metadata.LogSpecRFC6962
				l.SubmissionEndpoint = nil
				l.MonitoringEndpoint = nil
			},
			wantErr: "endpoint is required",
		},
		{
			name: "rfc6962 with static-ct endpoints",
			mutate: func(l *metadata.Log) {
				l.LogSpec = metadata.LogSpecRFC6962
				l.Endpoint = &metadata.Endpoint{URL: "https://example.com/"}
			},
			wantErr: "submission_endpoint must not be set",
		},
		{
			name:    "http endpoint rejected",
			mutate:  func(l *metadata.Log) { l.SubmissionEndpoint.URL = "http://example.com/" },
			wantErr: "unsupported URL scheme",
		},
		{
			name:    "endpoint without host rejected",
			mutate:  func(l *metadata.Log) { l.SubmissionEndpoint.URL = "https:///path" },
			wantErr: "URL host is required",
		},
		{
			name:    "negative mmd_seconds",
			mutate:  func(l *metadata.Log) { l.MMDSeconds = -1 },
			wantErr: "mmd_seconds must be >= 0",
		},
		{
			name:    "invalid intended_use",
			mutate:  func(l *metadata.Log) { l.IntendedUse = "staging" },
			wantErr: "intended_use: invalid value",
		},
		{
			name:    "missing temporal_interval",
			mutate:  func(l *metadata.Log) { l.TemporalInterval = nil },
			wantErr: "temporal_interval is required",
		},
		{
			name:    "zero start_inclusive",
			mutate:  func(l *metadata.Log) { l.TemporalInterval.StartInclusive = time.Time{} },
			wantErr: "temporal_interval.start_inclusive is required",
		},
		{
			name:    "zero end_exclusive",
			mutate:  func(l *metadata.Log) { l.TemporalInterval.EndExclusive = time.Time{} },
			wantErr: "temporal_interval.end_exclusive is required",
		},
		{
			name: "temporal_interval start equals end",
			mutate: func(l *metadata.Log) {
				l.TemporalInterval.EndExclusive = l.TemporalInterval.StartInclusive
			},
			wantErr: "must be before end_exclusive",
		},
		{
			name: "temporal_interval start after end",
			mutate: func(l *metadata.Log) {
				l.TemporalInterval.StartInclusive, l.TemporalInterval.EndExclusive =
					l.TemporalInterval.EndExclusive, l.TemporalInterval.StartInclusive
			},
			wantErr: "must be before end_exclusive",
		},
		{
			name:    "invalid status",
			mutate:  func(l *metadata.Log) { l.Status = "retired" },
			wantErr: "status: invalid value",
		},
		{
			name:    "decommissioned cannot be active",
			mutate:  func(l *metadata.Log) { l.IntendedUse = metadata.IntendedUseDecommissioned },
			wantErr: "status must not be active when intended_use is decommissioned",
		},
		{
			name:    "zero status_timestamp",
			mutate:  func(l *metadata.Log) { l.StatusTimestamp = time.Time{} },
			wantErr: "status_timestamp is required",
		},
		{
			name: "planned_changes invalid new_status",
			mutate: func(l *metadata.Log) {
				l.PlannedChanges = []metadata.PlannedChange{
					{NewStatus: "deleted", EffectiveDate: l.StatusTimestamp.Add(time.Hour)},
				}
			},
			wantErr: "planned_changes[0].new_status: invalid value",
		},
		{
			name: "planned_changes zero effective_date",
			mutate: func(l *metadata.Log) {
				l.PlannedChanges = []metadata.PlannedChange{
					{NewStatus: metadata.StatusReadOnly},
				}
			},
			wantErr: "planned_changes[0].effective_date is required",
		},
		{
			name: "planned_changes effective_date not after status_timestamp",
			mutate: func(l *metadata.Log) {
				l.PlannedChanges = []metadata.PlannedChange{
					{NewStatus: metadata.StatusReadOnly, EffectiveDate: l.StatusTimestamp},
				}
			},
			wantErr: "must be after status_timestamp",
		},
		{
			name: "planned_changes out of chronological order",
			mutate: func(l *metadata.Log) {
				l.PlannedChanges = []metadata.PlannedChange{
					{NewStatus: metadata.StatusReadOnly, EffectiveDate: l.StatusTimestamp.Add(48 * time.Hour)},
					{NewStatus: metadata.StatusInactive, EffectiveDate: l.StatusTimestamp.Add(24 * time.Hour)},
				}
			},
			wantErr: "must be after planned_changes[0].effective_date",
		},
		{
			name: "planned_changes[0] same as current status",
			mutate: func(l *metadata.Log) {
				l.PlannedChanges = []metadata.PlannedChange{
					{NewStatus: metadata.StatusActive, EffectiveDate: l.StatusTimestamp.Add(time.Hour)},
				}
			},
			wantErr: "must differ from previous status",
		},
		{
			name: "planned_changes consecutive duplicate status",
			mutate: func(l *metadata.Log) {
				l.PlannedChanges = []metadata.PlannedChange{
					{NewStatus: metadata.StatusReadOnly, EffectiveDate: l.StatusTimestamp.Add(24 * time.Hour)},
					{NewStatus: metadata.StatusReadOnly, EffectiveDate: l.StatusTimestamp.Add(48 * time.Hour)},
				}
			},
			wantErr: "must differ from previous status",
		},
		{
			name: "decommissioned planned change to active rejected",
			mutate: func(l *metadata.Log) {
				l.IntendedUse = metadata.IntendedUseDecommissioned
				l.Status = metadata.StatusReadOnly
				l.PlannedChanges = []metadata.PlannedChange{
					{NewStatus: metadata.StatusActive, EffectiveDate: l.StatusTimestamp.Add(24 * time.Hour)},
				}
			},
			wantErr: "planned_changes[0].new_status must not be active when intended_use is decommissioned",
		},
		{
			name: "final_tree_head forbidden when active",
			mutate: func(l *metadata.Log) {
				l.FinalTreeHead = &metadata.FinalTreeHead{
					SHA256RootHash: validRootHash(),
					TreeSize:       10,
				}
			},
			wantErr: "final_tree_head must not be set when status is active",
		},
		{
			name: "final_tree_head wrong hash length",
			mutate: func(l *metadata.Log) {
				l.Status = metadata.StatusReadOnly
				l.FinalTreeHead = &metadata.FinalTreeHead{
					SHA256RootHash: base64.StdEncoding.EncodeToString([]byte("short")),
					TreeSize:       10,
				}
			},
			wantErr: "final_tree_head.sha256_root_hash: decoded length is 5 bytes",
		},
		{
			name: "final_tree_head negative tree_size",
			mutate: func(l *metadata.Log) {
				l.Status = metadata.StatusReadOnly
				l.FinalTreeHead = &metadata.FinalTreeHead{
					SHA256RootHash: validRootHash(),
					TreeSize:       -1,
				}
			},
			wantErr: "final_tree_head.tree_size must be >= 0",
		},
		{
			name:    "log_software missing name",
			mutate:  func(l *metadata.Log) { l.LogSoftware = &metadata.LogSoftware{Version: "v0.2.0"} },
			wantErr: "log_software.name is required",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := validStaticCTLog()
			tc.mutate(l)
			err := l.Validate()
			if err == nil {
				t.Fatalf("Validate() = nil, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() error = %q, want substring %q", err.Error(), tc.wantErr)
			}
			if _, merr := l.Marshal(); merr == nil {
				t.Fatalf("Marshal() = nil on invalid Log, want error")
			}
		})
	}
}

func TestParse(t *testing.T) {
	baseBytes, err := validStaticCTLog().Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	baseJSON := string(baseBytes)

	readonlyLog := validStaticCTLog()
	readonlyLog.Status = metadata.StatusReadOnly
	readonlyLog.FinalTreeHead = &metadata.FinalTreeHead{
		SHA256RootHash: validRootHash(),
		TreeSize:       42,
	}
	readonlyBytes, err := readonlyLog.Marshal()
	if err != nil {
		t.Fatalf("Marshal readonly: %v", err)
	}
	readonlyJSON := string(readonlyBytes)

	for _, tc := range []struct {
		name    string
		in      string
		wantErr string
	}{
		{"missing mmd_seconds", strings.Replace(baseJSON, "  \"mmd_seconds\": 60,\n", "", 1), "mmd_seconds is required"},
		{"null mmd_seconds", strings.Replace(baseJSON, `"mmd_seconds": 60`, `"mmd_seconds": null`, 1), "mmd_seconds is required"},
		{"empty $schema", strings.Replace(baseJSON, `"`+metadata.SchemaURL+`"`, `""`, 1), "$schema: URL is required"},
		{"missing final_tree_head.tree_size", strings.Replace(readonlyJSON, ",\n    \"tree_size\": 42", "", 1), "final_tree_head.tree_size is required"},
		{"null final_tree_head.tree_size", strings.Replace(readonlyJSON, `"tree_size": 42`, `"tree_size": null`, 1), "final_tree_head.tree_size is required"},
		{"invalid JSON", `{`, "decode log metadata JSON"},
		{"top-level null", `null`, "key is required"},
		{"top-level array", `[]`, "decode log metadata JSON"},
		{"trailing token", baseJSON + `{}`, "after top-level value"},
		{"duplicate key", strings.Replace(baseJSON, `"mmd_seconds": 60,`, `"mmd_seconds": 60,`+"\n  \"mmd_seconds\": 60,", 1), "duplicate object member name"},
		{"float mmd_seconds", strings.Replace(baseJSON, `"mmd_seconds": 60`, `"mmd_seconds": 60.5`, 1), "decode log metadata JSON"},
		{"case-sensitive field matching", strings.Replace(baseJSON, `"log_id":`, `"LOG_ID":`, 1), "log_id is required"},
		{"invalid UTF-8", strings.Replace(baseJSON, `"TesseraCT"`, "\"Tessera\xffCT\"", 1), "invalid UTF-8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := metadata.Parse([]byte(tc.in)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Parse(%s) = %v, want error containing %q", tc.name, err, tc.wantErr)
			}
		})
	}

	t.Run("omitted $schema allowed", func(t *testing.T) {
		withoutSchema := strings.Replace(baseJSON, "  \"$schema\": \""+metadata.SchemaURL+"\",\n", "", 1)
		parsed, err := metadata.Parse([]byte(withoutSchema))
		if err != nil {
			t.Fatalf("Parse(omitted $schema) = %v, want nil", err)
		}
		if parsed.Schema != "" {
			t.Errorf("parsed.Schema = %q, want empty", parsed.Schema)
		}
	})

	t.Run("unknown future fields ignored", func(t *testing.T) {
		withExtra := strings.Replace(baseJSON, `"mmd_seconds": 60,`, `"mmd_seconds": 60,`+"\n  \"future_field\": true,", 1)
		if _, err := metadata.Parse([]byte(withExtra)); err != nil {
			t.Fatalf("Parse(with extra field) = %v, want nil", err)
		}
	})
}
