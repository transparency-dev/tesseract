// Copyright 2026 Google LLC. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"encoding/base64"
	"maps"
	"testing"
)

func TestKeyAnnotations(t *testing.T) {
	const (
		pubB64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECHOhXfvYgTcu+Fnl7M7niFj3FgqWlQpXUSWUDw2KAaJXvhGxdJTtmyciN5rWTiDtpeNENVmsUTHFS4XQgeRE0g=="
		logID  = "Ida8pGWG3oR5BIvzeNP2lqX0zFFs73zy2H/15xN0Ht0="
	)
	pubDER, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}

	got, err := keyAnnotations(pubDER)
	if err != nil {
		t.Fatalf("keyAnnotations: %v", err)
	}
	want := map[string]string{
		annotationPublicKey: pubB64,
		annotationLogID:     logID,
	}
	if !maps.Equal(got, want) {
		t.Errorf("keyAnnotations() = %v, want %v", got, want)
	}

	if _, err := keyAnnotations([]byte("not-der")); err == nil {
		t.Error("keyAnnotations(invalid) = nil, want error")
	}
}
