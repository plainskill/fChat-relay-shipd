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

	r, s, err := parseECDSASignature(sigBytes)
	if err != nil {
		return false
	}

	hash := sha256.Sum256([]byte(nonce))
	return ecdsa.Verify(pubKey, hash[:], r, s)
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
