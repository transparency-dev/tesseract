// Copyright 2026 The Tessera authors. All Rights Reserved.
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

package logger

import (
	"errors"
	"log/slog"
	"testing"

	"cloud.google.com/go/logging"
	"github.com/google/go-cmp/cmp"
)

type recordingEntryLogger struct {
	entries []logging.Entry
}

func (r *recordingEntryLogger) Log(e logging.Entry) {
	r.entries = append(r.entries, e)
}

type stringLogValuer string

func (v stringLogValuer) LogValue() slog.Value {
	return slog.StringValue("resolved:" + string(v))
}

type groupLogValuer struct {
	attrs []slog.Attr
}

func (g groupLogValuer) LogValue() slog.Value {
	return slog.GroupValue(g.attrs...)
}

func TestExporterAttrsAndGroups(t *testing.T) {
	tests := []struct {
		name        string
		withAttrs   []slog.Attr
		withGroup   string
		attrs       []slog.Attr
		wantPayload map[string]any
	}{
		{
			name:      "error in WithAttrs and record",
			withAttrs: []slog.Attr{slog.Any("static_err", errors.New("init boom"))},
			attrs:     []slog.Attr{slog.Any("error", errors.New("req boom"))},
			wantPayload: map[string]any{
				"message":    "test",
				"static_err": "init boom",
				"error":      "req boom",
			},
		},
		{
			name:      "LogValuer scalar and nested group",
			withAttrs: []slog.Attr{slog.Any("static_val", stringLogValuer("a"))},
			attrs: []slog.Attr{
				slog.Any("val", stringLogValuer("b")),
				slog.Any("options", groupLogValuer{attrs: []slog.Attr{
					slog.String("signer", "log"),
					slog.Group("witnesses", slog.Int("count", 2)),
				}}),
			},
			wantPayload: map[string]any{
				"message":    "test",
				"static_val": "resolved:a",
				"val":        "resolved:b",
				"options": map[string]any{
					"signer":    "log",
					"witnesses": map[string]any{"count": int64(2)},
				},
			},
		},
		{
			name:  "inline empty-key group",
			attrs: []slog.Attr{slog.Group("", slog.String("inlined", "yes"))},
			wantPayload: map[string]any{
				"message": "test",
				"inlined": "yes",
			},
		},
		{
			name:      "empty and zero-only groups omitted",
			withAttrs: []slog.Attr{slog.Group("empty_with")},
			attrs: []slog.Attr{
				slog.Group("empty_nested", slog.Attr{}),
				slog.Group("empty_deep", slog.Group("inner")),
				slog.Any("empty_valuer", groupLogValuer{}),
				slog.Attr{},
			},
			wantPayload: map[string]any{
				"message": "test",
			},
		},
		{
			name: "user level and time attrs preserved",
			attrs: []slog.Attr{
				slog.Uint64("level", 2),
				slog.String("time", "custom"),
			},
			wantPayload: map[string]any{
				"message": "test",
				"level":   uint64(2),
				"time":    "custom",
			},
		},
		{
			name:      "WithGroup nests record attrs",
			withAttrs: []slog.Attr{slog.Group("static_grp", slog.String("k", "v"))},
			withGroup: "req",
			attrs:     []slog.Attr{slog.String("method", "add-chain")},
			wantPayload: map[string]any{
				"message":    "test",
				"static_grp": map[string]any{"k": "v"},
				"req":        map[string]any{"method": "add-chain"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingEntryLogger{}
			var h slog.Handler = &Exporter{logger: rec, level: LevelExtreme}
			if len(tc.withAttrs) > 0 {
				h = h.WithAttrs(tc.withAttrs)
			}
			if tc.withGroup != "" {
				h = h.WithGroup(tc.withGroup)
			}

			slog.New(h).LogAttrs(t.Context(), slog.LevelInfo, "test", tc.attrs...)

			if len(rec.entries) != 1 {
				t.Fatalf("got %d entries, want 1", len(rec.entries))
			}
			if diff := cmp.Diff(tc.wantPayload, rec.entries[0].Payload); diff != "" {
				t.Errorf("Payload diff (-want +got):\n%s", diff)
			}
		})
	}
}
