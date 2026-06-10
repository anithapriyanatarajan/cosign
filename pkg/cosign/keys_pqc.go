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

package cosign

// EXPERIMENTAL: post-quantum (ML-DSA / FIPS 204) key-pair support for the
// key-based signing workflow.
//
// Go 1.26's crypto/x509 cannot (yet) encode ML-DSA keys, so we provide a
// minimal, self-contained PKCS#8 (private) and SubjectPublicKeyInfo (public)
// encoder/decoder here, using the NIST CSOR object identifiers for ML-DSA.
// The raw key material is produced by github.com/cloudflare/circl.
//
// This path is gated behind the experimental `--signing-algorithm ml-dsa-65`
// flag on `cosign generate-key-pair` and is NOT wired into Fulcio/Rekor or the
// keyless flow. It only proves the key-based generate -> sign -> verify path.

import (
	"crypto"
	"crypto/rand"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/secure-systems-lab/go-securesystemslib/encrypted"
	"github.com/sigstore/sigstore/pkg/signature"
)

// ExperimentalMLDSA65 is the value accepted by --signing-algorithm to select
// the experimental ML-DSA-65 post-quantum scheme.
const ExperimentalMLDSA65 = "ml-dsa-65"

// oidMLDSA65 is the NIST CSOR object identifier for ML-DSA-65 (id-ml-dsa-65),
// 2.16.840.1.101.3.4.3.18.
var oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

type pqcAlgorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
}

// pkcs8MLDSA mirrors the PKCS#8 OneAsymmetricKey structure carrying a raw
// ML-DSA private key in the privateKey OCTET STRING.
type pkcs8MLDSA struct {
	Version    int
	Algorithm  pqcAlgorithmIdentifier
	PrivateKey []byte
}

// spkiMLDSA mirrors SubjectPublicKeyInfo carrying a raw ML-DSA public key in
// the subjectPublicKey BIT STRING.
type spkiMLDSA struct {
	Algorithm pqcAlgorithmIdentifier
	PublicKey asn1.BitString
}

// IsExperimentalPQCAlgorithm reports whether the given --signing-algorithm
// value selects an experimental post-quantum scheme handled by this file.
func IsExperimentalPQCAlgorithm(algorithm string) bool {
	return algorithm == ExperimentalMLDSA65
}

// GeneratePQCKeyPair generates an experimental post-quantum key pair for the
// given algorithm and returns it as encrypted-private + public PEM bytes,
// matching the shape of GenerateKeyPair's output (cosign.key / cosign.pub).
func GeneratePQCKeyPair(algorithm string, pf PassFunc) (*KeysBytes, error) {
	if algorithm != ExperimentalMLDSA65 {
		return nil, fmt.Errorf("unsupported experimental PQC algorithm: %q", algorithm)
	}

	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating ML-DSA-65 key pair: %w", err)
	}

	// Encode the private key as PKCS#8 with the ML-DSA-65 OID.
	pkcs8, err := asn1.Marshal(pkcs8MLDSA{
		Version:    0,
		Algorithm:  pqcAlgorithmIdentifier{Algorithm: oidMLDSA65},
		PrivateKey: priv.Bytes(),
	})
	if err != nil {
		return nil, fmt.Errorf("marshaling ML-DSA-65 PKCS#8: %w", err)
	}

	password := []byte{}
	if pf != nil {
		password, err = pf(true)
		if err != nil {
			return nil, err
		}
	}

	encBytes, err := encrypted.Encrypt(pkcs8, password)
	if err != nil {
		return nil, fmt.Errorf("encrypting private key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  SigstorePrivateKeyPemType,
		Bytes: encBytes,
	})

	// Encode the public key as SubjectPublicKeyInfo with the ML-DSA-65 OID.
	spki, err := asn1.Marshal(spkiMLDSA{
		Algorithm: pqcAlgorithmIdentifier{Algorithm: oidMLDSA65},
		PublicKey: asn1.BitString{Bytes: pub.Bytes(), BitLength: len(pub.Bytes()) * 8},
	})
	if err != nil {
		return nil, fmt.Errorf("marshaling ML-DSA-65 SPKI: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: spki,
	})

	return &KeysBytes{
		PrivateBytes: privPEM,
		PublicBytes:  pubPEM,
		password:     password,
	}, nil
}

// LoadPQCPrivateKey decrypts and parses an experimental ML-DSA-65 private key
// from PEM produced by GeneratePQCKeyPair. The returned key implements
// crypto.Signer (sign with crypto.Hash(0)).
func LoadPQCPrivateKey(pemBytes, password []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM block")
	}
	der, err := encrypted.Decrypt(block.Bytes, password)
	if err != nil {
		return nil, fmt.Errorf("decrypting private key: %w", err)
	}
	var info pkcs8MLDSA
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return nil, fmt.Errorf("unmarshaling PKCS#8: %w", err)
	}
	if !info.Algorithm.Algorithm.Equal(oidMLDSA65) {
		return nil, fmt.Errorf("unexpected algorithm OID: %v", info.Algorithm.Algorithm)
	}
	var sk mldsa65.PrivateKey
	if err := sk.UnmarshalBinary(info.PrivateKey); err != nil {
		return nil, fmt.Errorf("unpacking ML-DSA-65 private key: %w", err)
	}
	return &sk, nil
}

// LoadPQCPublicKey parses an experimental ML-DSA-65 public key from PEM
// produced by GeneratePQCKeyPair.
func LoadPQCPublicKey(pemBytes []byte) (*mldsa65.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM block")
	}
	var info spkiMLDSA
	if _, err := asn1.Unmarshal(block.Bytes, &info); err != nil {
		return nil, fmt.Errorf("unmarshaling SPKI: %w", err)
	}
	if !info.Algorithm.Algorithm.Equal(oidMLDSA65) {
		return nil, fmt.Errorf("unexpected algorithm OID: %v", info.Algorithm.Algorithm)
	}
	var vk mldsa65.PublicKey
	if err := vk.UnmarshalBinary(info.PublicKey.Bytes); err != nil {
		return nil, fmt.Errorf("unpacking ML-DSA-65 public key: %w", err)
	}
	return &vk, nil
}

// MLDSA65SignerVerifier adapts an experimental ML-DSA-65 key pair to the
// sigstore signature.SignerVerifier interface so that the k8s sign/verify code
// paths can consume a PQC key the same way they consume classical keys.
//
// ML-DSA signs the message directly (no pre-hash), so SignMessage/VerifySignature
// read the full message and ignore any hash options the caller may pass.
type MLDSA65SignerVerifier struct {
	priv *mldsa65.PrivateKey
	pub  *mldsa65.PublicKey
}

// PublicKey returns the underlying ML-DSA-65 public key.
func (sv *MLDSA65SignerVerifier) PublicKey(_ ...signature.PublicKeyOption) (crypto.PublicKey, error) {
	return sv.pub, nil
}

// SignMessage reads the full message and produces an ML-DSA-65 signature.
func (sv *MLDSA65SignerVerifier) SignMessage(message io.Reader, _ ...signature.SignOption) ([]byte, error) {
	if sv.priv == nil {
		return nil, fmt.Errorf("no private key available for signing")
	}
	msg, err := io.ReadAll(message)
	if err != nil {
		return nil, fmt.Errorf("reading message: %w", err)
	}
	// ML-DSA signs the message directly: HashFunc must be crypto.Hash(0).
	return sv.priv.Sign(rand.Reader, msg, crypto.Hash(0))
}

// VerifySignature reads the full message and verifies an ML-DSA-65 signature.
func (sv *MLDSA65SignerVerifier) VerifySignature(sig, message io.Reader, _ ...signature.VerifyOption) error {
	sigBytes, err := io.ReadAll(sig)
	if err != nil {
		return fmt.Errorf("reading signature: %w", err)
	}
	msg, err := io.ReadAll(message)
	if err != nil {
		return fmt.Errorf("reading message: %w", err)
	}
	if !mldsa65.Verify(sv.pub, msg, nil, sigBytes) {
		return fmt.Errorf("invalid ML-DSA-65 signature")
	}
	return nil
}

// LoadPQCSignerVerifier decrypts an experimental ML-DSA-65 private key from PEM
// and returns a signature.SignerVerifier backed by it.
func LoadPQCSignerVerifier(pemBytes, password []byte) (signature.SignerVerifier, error) {
	signer, err := LoadPQCPrivateKey(pemBytes, password)
	if err != nil {
		return nil, err
	}
	priv, ok := signer.(*mldsa65.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unexpected experimental PQC private key type %T", signer)
	}
	pub, ok := priv.Public().(*mldsa65.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unexpected experimental PQC public key type %T", priv.Public())
	}
	return &MLDSA65SignerVerifier{priv: priv, pub: pub}, nil
}

// LoadPQCVerifier parses an experimental ML-DSA-65 public key from PEM and
// returns a signature.Verifier backed by it.
func LoadPQCVerifier(pemBytes []byte) (signature.Verifier, error) {
	pub, err := LoadPQCPublicKey(pemBytes)
	if err != nil {
		return nil, err
	}
	return &MLDSA65SignerVerifier{pub: pub}, nil
}

// IsExperimentalPQCPublicKeyPEM reports whether the given PEM-encoded public key
// is an experimental post-quantum key handled by this file (ML-DSA-65).
func IsExperimentalPQCPublicKeyPEM(pemBytes []byte) bool {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return false
	}
	var info spkiMLDSA
	if _, err := asn1.Unmarshal(block.Bytes, &info); err != nil {
		return false
	}
	return info.Algorithm.Algorithm.Equal(oidMLDSA65)
}
