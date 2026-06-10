//
// Copyright 2026 The Sigstore Authors.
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

// EXPERIMENTAL: proves the post-quantum (ML-DSA-65) key-based workflow using
// the REAL cosign generate-key-pair code path:
//
//	GeneratePQCKeyPair  ->  LoadPQCPrivateKey/sign  ->  LoadPQCPublicKey/verify
//
// This exercises the same encode/decode (custom PKCS#8 / SPKI) used by the
// `cosign generate-key-pair --signing-algorithm ml-dsa-65` command.
package cosign

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestExperimentalPQCKeyBasedWorkflow(t *testing.T) {
	// 1. generate-key-pair --signing-algorithm ml-dsa-65 (no password).
	keys, err := GeneratePQCKeyPair(ExperimentalMLDSA65, nil)
	if err != nil {
		t.Fatalf("generate-key-pair (ml-dsa-65): %v", err)
	}
	t.Logf("generate-key-pair: wrote ML-DSA-65 PEM (priv=%d bytes, pub=%d bytes)",
		len(keys.PrivateBytes), len(keys.PublicBytes))

	payload := []byte("experimental cosign sign-blob payload: hello post-quantum world")

	// 2. sign-blob: decode the private key from PEM and sign.
	signer, err := LoadPQCPrivateKey(keys.PrivateBytes, keys.Password())
	if err != nil {
		t.Fatalf("loading private key: %v", err)
	}
	// ML-DSA signs the message directly: HashFunc must be crypto.Hash(0).
	sig, err := signer.Sign(rand.Reader, payload, crypto.Hash(0))
	if err != nil {
		t.Fatalf("sign-blob: %v", err)
	}
	t.Logf("sign-blob: produced ML-DSA-65 signature (%d bytes)", len(sig))

	// 3. verify-blob --key: decode the public key from PEM and verify.
	pub, err := LoadPQCPublicKey(keys.PublicBytes)
	if err != nil {
		t.Fatalf("loading public key: %v", err)
	}
	if !mldsa65.Verify(pub, payload, nil, sig) {
		t.Fatal("verify-blob: valid signature was rejected")
	}
	t.Log("verify-blob: valid signature accepted")

	// 4. negative control: a tampered payload must fail verification.
	tampered := append(bytes.Clone(payload), '!')
	if mldsa65.Verify(pub, tampered, nil, sig) {
		t.Fatal("verify-blob: tampered payload was incorrectly accepted")
	}
	t.Log("verify-blob: tampered payload correctly rejected")
}

func TestExperimentalPQCRoundTripWithPassword(t *testing.T) {
	pf := func(bool) ([]byte, error) { return []byte("hunter2"), nil }

	keys, err := GeneratePQCKeyPair(ExperimentalMLDSA65, pf)
	if err != nil {
		t.Fatalf("generate-key-pair (ml-dsa-65): %v", err)
	}

	// Wrong password must fail to decrypt.
	if _, err := LoadPQCPrivateKey(keys.PrivateBytes, []byte("wrong")); err == nil {
		t.Fatal("expected decryption failure with wrong password")
	}

	// Correct password round-trips and can sign/verify.
	signer, err := LoadPQCPrivateKey(keys.PrivateBytes, keys.Password())
	if err != nil {
		t.Fatalf("loading private key with correct password: %v", err)
	}
	payload := []byte("password-protected payload")
	sig, err := signer.Sign(rand.Reader, payload, crypto.Hash(0))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	pub, err := LoadPQCPublicKey(keys.PublicBytes)
	if err != nil {
		t.Fatalf("loading public key: %v", err)
	}
	if !mldsa65.Verify(pub, payload, nil, sig) {
		t.Fatal("valid signature rejected after password round-trip")
	}
}

func TestExperimentalPQCRejectsUnknownAlgorithm(t *testing.T) {
	if _, err := GeneratePQCKeyPair("ml-dsa-87", nil); err == nil {
		t.Fatal("expected error for unsupported experimental algorithm")
	}
}
