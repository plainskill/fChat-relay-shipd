// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 plainskill
package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

func GenerateNonce() (string, error) {
	b := make([]byte, 64)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// relayAuthDomain domain-separates relay authentication signatures from
// every other signed payload in the protocol. Clients sign
// relayAuthDomain+"\n"+nonce; a malicious relay can no longer harvest a
// signature over a bare nonce and replay it as a chat/vote payload.
const relayAuthDomain = "fchat-relay-auth-v1"

func authDigest(nonce string) []byte {
	h := sha256.Sum256([]byte(relayAuthDomain + "\n" + nonce))
	return h[:]
}

// CanonicalPubkey re-encodes a P-256 pubkey as padded lowercase hex so the
// same key presented in different hex cases is one identity.
func CanonicalPubkey(pubkeyHex string) (string, bool) {
	if len(pubkeyHex) != 128 {
		return "", false
	}
	xBytes, err := hex.DecodeString(pubkeyHex[:64])
	if err != nil {
		return "", false
	}
	yBytes, err := hex.DecodeString(pubkeyHex[64:])
	if err != nil {
		return "", false
	}
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	if !elliptic.P256().IsOnCurve(x, y) {
		return "", false
	}
	return fmt.Sprintf("%064x%064x", x, y), true
}

func VerifySignature(pubkeyHex, signatureB64, nonce string) bool {
	// P-256 coordinates: 2 × 32 bytes × 2 hex chars = 128
	if len(pubkeyHex) != 128 {
		return false
	}
	xBytes, err := hex.DecodeString(pubkeyHex[:64])
	if err != nil {
		return false
	}
	yBytes, err := hex.DecodeString(pubkeyHex[64:])
	if err != nil {
		return false
	}

	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)

	if !elliptic.P256().IsOnCurve(x, y) {
		return false
	}

	pubKey := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     x,
		Y:     y,
	}

	sigBytes, err := base64urlDecode(signatureB64)
	if err != nil {
		return false
	}

	// Accept DER (canonical) and raw P1363 r||s (what WebCrypto emits).
	// A raw signature can coincidentally start with 0x30, so fall back to
	// raw parsing when DER parsing fails on a 64-byte signature.
	var r, s *big.Int
	if len(sigBytes) > 0 && sigBytes[0] == 0x30 {
		r, s, err = parseECDSASignature(sigBytes)
	}
	if (err != nil || r == nil) && len(sigBytes) == 64 {
		err = nil
		r = new(big.Int).SetBytes(sigBytes[:32])
		s = new(big.Int).SetBytes(sigBytes[32:])
	}
	if err != nil || r == nil {
		return false
	}
	if r.Sign() <= 0 || s.Sign() <= 0 {
		return false
	}
	halfN := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	if s.Cmp(halfN) > 0 {
		return false
	}

	return ecdsa.Verify(pubKey, authDigest(nonce), r, s)
}

func parseECDSASignature(sig []byte) (r, s *big.Int, err error) {
	if len(sig) < 8 || sig[0] != 0x30 {
		return nil, nil, fmt.Errorf("invalid DER signature header")
	}

	offset := 2
	if sig[1]&0x80 != 0 {
		lenBytes := int(sig[1] & 0x7f)
		if 2+lenBytes > len(sig) {
			return nil, nil, fmt.Errorf("invalid DER length")
		}
		offset = 2 + lenBytes
	}

	if offset >= len(sig) || sig[offset] != 0x02 {
		return nil, nil, fmt.Errorf("expected INTEGER tag for r at offset %d", offset)
	}
	offset++
	if offset >= len(sig) {
		return nil, nil, fmt.Errorf("missing INTEGER length for r")
	}
	rLen := int(sig[offset])
	offset++
	if offset+rLen > len(sig) {
		return nil, nil, fmt.Errorf("r extends beyond signature")
	}
	r = new(big.Int).SetBytes(sig[offset : offset+rLen])
	if r.Sign() <= 0 {
		return nil, nil, fmt.Errorf("r must be positive")
	}
	offset += rLen

	if offset >= len(sig) || sig[offset] != 0x02 {
		return nil, nil, fmt.Errorf("expected INTEGER tag for s at offset %d", offset)
	}
	offset++
	if offset >= len(sig) {
		return nil, nil, fmt.Errorf("missing INTEGER length for s")
	}
	sLen := int(sig[offset])
	offset++
	if offset+sLen > len(sig) {
		return nil, nil, fmt.Errorf("s extends beyond signature")
	}
	s = new(big.Int).SetBytes(sig[offset : offset+sLen])
	if s.Sign() <= 0 {
		return nil, nil, fmt.Errorf("s must be positive")
	}
	offset += sLen

	if offset != len(sig) {
		return nil, nil, fmt.Errorf("trailing data after signature")
	}

	halfN := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	if s.Cmp(halfN) > 0 {
		return nil, nil, fmt.Errorf("s must be in low half of curve order")
	}

	return r, s, nil
}

func base64urlDecode(s string) ([]byte, error) {
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	return base64.StdEncoding.DecodeString(s)
}
