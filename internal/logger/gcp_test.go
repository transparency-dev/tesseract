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
	"log/slog"
	"testing"
)

func TestGCPReplaceAttr(t *testing.T) {
	tests := []struct {
		name   string
		groups []string
		in     slog.Attr
		want   slog.Attr
	}{
		{
			name: "top-level level mapped to severity",
			in:   slog.Any(slog.LevelKey, slog.LevelWarn),
			want: slog.String("severity", "WARNING"),
		},
		{
			name:   "grouped level left untouched",
			groups: []string{"nested"},
			in:     slog.String("level", "custom"),
			want:   slog.String("level", "custom"),
		},
		{
			name:   "grouped msg left untouched",
			groups: []string{"nested"},
			in:     slog.String("msg", "inner"),
			want:   slog.String("msg", "inner"),
		},
		{
			name: "top-level non-slog.Level level does not panic",
			in:   slog.Uint64("level", 2),
			want: slog.Uint64("level", 2),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := GCPReplaceAttr(tc.groups, tc.in); !got.Equal(tc.want) {
				t.Errorf("GCPReplaceAttr(%v, %v) = %v, want %v", tc.groups, tc.in, got, tc.want)
			}
		})
	}
}
