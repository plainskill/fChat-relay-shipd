// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 plainskill
package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

func TestGenerateNonce(t *testing.T) {
	n1, err := GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce() error: %v", err)
	}
	n2, err := GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce() error: %v", err)
	}
	if len(n1) != 128 {
		t.Errorf("nonce length = %d, want 128", len(n1))
	}
	if n1 == n2 {
		t.Error("two nonces should not be equal")
	}
}

func TestVerifySignature_Valid(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubKey := privKey.PublicKey

	xHex := hex.EncodeToString(pubKey.X.Bytes())
	yHex := hex.EncodeToString(pubKey.Y.Bytes())
	for len(xHex) < 64 {
		xHex = "0" + xHex
	}
	for len(yHex) < 64 {
		yHex = "0" + yHex
	}
	pubkeyHex := xHex + yHex

	nonce := "test-nonce-1234"
	hash := authDigest(nonce)
	r, s, err := ecdsa.Sign(rand.Reader, privKey, hash)
	if err != nil {
		t.Fatal(err)
	}
	halfN := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	if s.Cmp(halfN) > 0 {
		s.Sub(elliptic.P256().Params().N, s)
	}
	sigDER := encodeDER(r, s)
	sigB64 := base64.StdEncoding.EncodeToString(sigDER)

	if !VerifySignature(pubkeyHex, sigB64, nonce) {
		t.Error("VerifySignature() = false, want true for valid signature")
	}
}

func TestVerifySignature_InvalidSignature(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubKey := privKey.PublicKey

	xHex := hex.EncodeToString(pubKey.X.Bytes())
	yHex := hex.EncodeToString(pubKey.Y.Bytes())
	for len(xHex) < 64 {
		xHex = "0" + xHex
	}
	for len(yHex) < 64 {
		yHex = "0" + yHex
	}
	pubkeyHex := xHex + yHex

	if VerifySignature(pubkeyHex, "invalidsig==", "test-nonce") {
		t.Error("VerifySignature() = true for invalid signature")
	}
}

func TestVerifySignature_WrongNonce(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubKey := privKey.PublicKey

	xHex := hex.EncodeToString(pubKey.X.Bytes())
	yHex := hex.EncodeToString(pubKey.Y.Bytes())
	for len(xHex) < 64 {
		xHex = "0" + xHex
	}
	for len(yHex) < 64 {
		yHex = "0" + yHex
	}
	pubkeyHex := xHex + yHex

	nonce := "correct-nonce"
	hash := authDigest(nonce)
	r, s, err := ecdsa.Sign(rand.Reader, privKey, hash)
	if err != nil {
		t.Fatal(err)
	}
	halfN := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	if s.Cmp(halfN) > 0 {
		s.Sub(elliptic.P256().Params().N, s)
	}
	sigDER := encodeDER(r, s)
	sigB64 := base64.StdEncoding.EncodeToString(sigDER)

	if VerifySignature(pubkeyHex, sigB64, "wrong-nonce") {
		t.Error("VerifySignature() = true for wrong nonce")
	}
}

func TestVerifySignature_InvalidPubkeyLength(t *testing.T) {
	if VerifySignature("tooshort", "sig==", "nonce") {
		t.Error("VerifySignature() = true for short pubkey")
	}
}

func TestVerifySignature_NotOnCurve(t *testing.T) {
	pubkeyHex := hex.EncodeToString(big.NewInt(0).Bytes()) + hex.EncodeToString(big.NewInt(0).Bytes())
	for len(pubkeyHex) < 128 {
		pubkeyHex = "0" + pubkeyHex
	}
	if VerifySignature(pubkeyHex, "sig==", "nonce") {
		t.Error("VerifySignature() = true for point not on curve")
	}
}

func TestVerifySignature_HighSRejected(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubKey := privKey.PublicKey

	xHex := hex.EncodeToString(pubKey.X.Bytes())
	yHex := hex.EncodeToString(pubKey.Y.Bytes())
	for len(xHex) < 64 {
		xHex = "0" + xHex
	}
	for len(yHex) < 64 {
		yHex = "0" + yHex
	}
	pubkeyHex := xHex + yHex

	nonce := "test-high-s"
	hash := authDigest(nonce)
	r, s, err := ecdsa.Sign(rand.Reader, privKey, hash)
	if err != nil {
		t.Fatal(err)
	}
	halfN := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	if s.Cmp(halfN) <= 0 {
		s.Sub(elliptic.P256().Params().N, s)
	}
	sigDER := encodeDER(r, s)
	sigB64 := base64.StdEncoding.EncodeToString(sigDER)

	if VerifySignature(pubkeyHex, sigB64, nonce) {
		t.Error("VerifySignature() = true for high-S signature, want false")
	}
}

func TestBase64urlDecode(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"aGVsbG8=", "hello"},
		{"aGVsbG8", "hello"},
		{"_w==", "\xff"},
		{"-w==", "\xfb"},
	}
	for _, tt := range tests {
		got, err := base64urlDecode(tt.input)
		if err != nil {
			t.Errorf("base64urlDecode(%q) error: %v", tt.input, err)
		} else if string(got) != tt.want {
			t.Errorf("base64urlDecode(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

// Regression: truncated DER must return an error, never panic. The parser
// previously read the INTEGER length byte without a bounds check after
// consuming the tag, so a signature ending in the tag byte crashed the
// relay (unauthenticated remote DoS via the single Hub goroutine).
func TestParseECDSASignature_Truncated(t *testing.T) {
	cases := map[string][]byte{
		// r INTEGER tag is the final byte (missing r length), long-form
		// SEQUENCE length so the tag lands at the last index with len >= 8
		// (short-form variant is caught by the len < 8 guard).
		"missing r length": {0x30, 0x86, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x02},
		// s INTEGER tag is the final byte (missing s length)
		"missing s length": {0x30, 0x08, 0x02, 0x03, 0x01, 0x02, 0x03, 0x02},
		// long-form SEQUENCE length, then r tag as final byte
		"long-form missing r length": {0x30, 0x81, 0x05, 0x02},
		// r length present but r bytes truncated
		"truncated r bytes": {0x30, 0x06, 0x02, 0x05, 0x01},
		// s length present but s bytes truncated
		"truncated s bytes": {0x30, 0x08, 0x02, 0x02, 0x01, 0x02, 0x02, 0x05, 0x01},
		// SEQUENCE header alone
		"header only":    {0x30},
		"header and len": {0x30, 0x00},
	}
	for name, der := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := parseECDSASignature(der); err == nil {
				t.Errorf("parseECDSASignature(%x) = nil error, want error", der)
			}
		})
	}
}

func TestVerifySignature_RawP1363(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := fmt.Sprintf("%064x%064x", privKey.PublicKey.X, privKey.PublicKey.Y)
	nonce := "raw-nonce"
	r, s, err := ecdsa.Sign(rand.Reader, privKey, authDigest(nonce))
	if err != nil {
		t.Fatal(err)
	}
	halfN := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	if s.Cmp(halfN) > 0 {
		s.Sub(elliptic.P256().Params().N, s)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	sigB64 := base64.RawURLEncoding.EncodeToString(raw)
	if !VerifySignature(pubHex, sigB64, nonce) {
		t.Error("raw P1363 signature rejected")
	}
	// Uppercase pubkey hex must verify and canonicalize identically.
	if !VerifySignature(strings.ToUpper(pubHex), sigB64, nonce) {
		t.Error("uppercase pubkey rejected")
	}
	canon, ok := CanonicalPubkey(strings.ToUpper(pubHex))
	if !ok || canon != pubHex {
		t.Errorf("CanonicalPubkey = %q,%v want %q,true", canon, ok, pubHex)
	}
	if VerifySignature(pubHex, sigB64, "other-nonce") {
		t.Error("raw signature accepted for wrong nonce")
	}
}

func encodeDER(r, s *big.Int) []byte {
	rb := r.Bytes()
	sb := s.Bytes()
	if rb[0]&0x80 != 0 {
		rb = append([]byte{0x00}, rb...)
	}
	if sb[0]&0x80 != 0 {
		sb = append([]byte{0x00}, sb...)
	}
	sig := []byte{0x02, byte(len(rb))}
	sig = append(sig, rb...)
	sig = append(sig, 0x02, byte(len(sb)))
	sig = append(sig, sb...)
	totalLen := byte(len(sig))
	return append([]byte{0x30, totalLen}, sig...)
}
