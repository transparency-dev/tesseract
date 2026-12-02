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
	"context"
	"crypto"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/transparency-dev/tesseract/internal/signer"
)

// NewSecretsManagerSigner creates a new crypto.Signer from the ECDSA or ML-DSA-44 key pair
// stored in AWS Secrets Manager.
func NewSecretsManagerSigner(ctx context.Context, publicKeySecretName, privateKeySecretName string) (crypto.Signer, error) {
	sdkConfig, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load default AWS configuration: %v", err)
	}

	client := secretsmanager.NewFromConfig(sdkConfig)

	pubPEM, err := secretString(ctx, client, publicKeySecretName)
	if err != nil {
		return nil, fmt.Errorf("failed to get public key secret PEM (%s): %w", publicKeySecretName, err)
	}
	privPEM, err := secretString(ctx, client, privateKeySecretName)
	if err != nil {
		return nil, fmt.Errorf("failed to get private key secret PEM (%s): %w", privateKeySecretName, err)
	}

	return signer.NewFromPEM(pubPEM, privPEM)
}

func secretString(ctx context.Context, client *secretsmanager.Client, secretName string) ([]byte, error) {
	input := &secretsmanager.GetSecretValueInput{
		SecretId: aws.String(secretName),
	}

	result, err := client.GetSecretValue(ctx, input)
	if err != nil {
		// For a list of exceptions thrown, see
		// https://<<{{DocsDomain}}>>/secretsmanager/latest/apireference/API_GetSecretValue.html
		return nil, fmt.Errorf("failed to get secret value: %w", err)
	}
	if result.SecretString == nil {
		return nil, fmt.Errorf("secretString is nil for secret %s", secretName)
	}

	return []byte(*result.SecretString), nil
}
