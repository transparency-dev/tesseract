// Copyright 2025 The Tessera authors. All Rights Reserved.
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

package main

import (
	"crypto"
	"fmt"
	"os"

	"github.com/transparency-dev/tesseract/internal/signer"
)

// NewLocalSigner creates a new crypto.Signer from the ECDSA or ML-DSA-44 key pair
// stored in local disk PEM files.
func NewLocalSigner(publicKeyFile, privateKeyFile string) (crypto.Signer, error) {
	publicKeyPEM, err := os.ReadFile(publicKeyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read public key file %s: %w", publicKeyFile, err)
	}

	privateKeyPEM, err := os.ReadFile(privateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key file %s: %w", privateKeyFile, err)
	}

	return signer.NewFromPEM(publicKeyPEM, privateKeyPEM)
}
