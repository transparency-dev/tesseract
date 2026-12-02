// Copyright 2024 Google LLC. All Rights Reserved.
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
	"context"
	"crypto"
	"errors"
	"fmt"
	"hash/crc32"
	"log/slog"
	"strings"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/transparency-dev/tesseract/internal/signer"
	"golang.org/x/mod/sumdb/note"
)

// NewSecretManagerSigner creates a new crypto.Signer from the ECDSA or ML-DSA-44 key pair
// stored in Google Cloud Secret Manager.
func NewSecretManagerSigner(ctx context.Context, publicKeySecretName, privateKeySecretName string) (crypto.Signer, error) {
	client, err := secretmanager.NewClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to create secret manager client: %w", err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			slog.WarnContext(ctx, "Failed to close secret manager client", slog.Any("error", err))
		}
	}()

	if strings.HasSuffix(privateKeySecretName, "/latest") {
		slog.WarnContext(ctx, "Secret version configured to use 'latest' alias; log key will change if a newer version is created.")
	}

	pubPEM, err := secret(ctx, client, publicKeySecretName)
	if err != nil {
		return nil, fmt.Errorf("failed to get public key secret PEM (%s): %w", publicKeySecretName, err)
	}
	privPEM, err := secret(ctx, client, privateKeySecretName)
	if err != nil {
		return nil, fmt.Errorf("failed to get private key secret PEM (%s): %w", privateKeySecretName, err)
	}

	return signer.NewFromPEM(pubPEM, privPEM)
}

func secret(ctx context.Context, client *secretmanager.Client, secretName string) ([]byte, error) {
	resp, err := client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{
		Name: secretName,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to access secret version: %w", err)
	}
	// Verify the data checksum.
	crc32c := crc32.MakeTable(crc32.Castagnoli)
	checksum := int64(crc32.Checksum(resp.Payload.Data, crc32c))
	if checksum != *resp.Payload.DataCrc32C {
		return nil, errors.New("data corruption detected")
	}

	return resp.Payload.Data, nil
}

// NewSecretManagerNoteSigner creates a new note.Signer that uses a note-formated Ed25519 key stored in
// Google Cloud Secret Manager.
func NewSecretManagerNoteSigner(ctx context.Context, privateKeySecretName string) (note.Signer, error) {
	client, err := secretmanager.NewClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to create secret manager client: %w", err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			slog.WarnContext(ctx, "Failed to close secret manager client", slog.Any("error", err))
		}
	}()

	secK, err := secret(ctx, client, privateKeySecretName)
	if err != nil {
		return nil, fmt.Errorf("failed to access %q: %v", privateKeySecretName, err)
	}

	return note.NewSigner(string(secK))
}

// multiStringFlag allows a flag to be specified multiple times on the command
// line, and stores all of these values.
type multiStringFlag []string

func (ms *multiStringFlag) String() string {
	return strings.Join(*ms, ",")
}

func (ms *multiStringFlag) Set(w string) error {
	*ms = append(*ms, w)
	return nil
}
