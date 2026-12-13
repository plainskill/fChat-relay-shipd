// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 plainskill
package relay

import (
	"encoding/json"
	"testing"
)

func TestHub_HandleAuth_Valid(t *testing.T) {
	storage, err := NewStorage(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer storage.Close()

	hub := NewHub("testkey", storage, 168*60*60*1e9, 1.0, 10, 0)
	go hub.Run()
	defer hub.Close()

	client := &Client{
		hub:         hub,
		send:        make(chan []byte, 10),
		nonce:       "testnonce",
		rateLimiter: NewRateLimiter(1.0, 10),
	}

	envelope := map[string]json.RawMessage{
		"type":     json.RawMessage(`"auth"`),
		"pubkey":   json.RawMessage(`""`),
		"username": json.RawMessage(`"testuser"`),
		"sig":      json.RawMessage(`"invalid"`),
		"nonce":    json.RawMessage(`"testnonce"`),
		"usageKey": json.RawMessage(`"testkey"`),
	}

	hub.incoming <- &IncomingMessage{client: client, data: mustMarshal(envelope)}
	msg := <-client.send

	var resp map[string]string
	json.Unmarshal(msg, &resp)
	if resp["type"] != "auth_fail" {
		t.Errorf("auth with invalid sig: type = %q, want auth_fail", resp["type"])
	}
}

func TestHub_HandleAuth_InvalidNonce(t *testing.T) {
	storage, _ := NewStorage(t.TempDir() + "/test.db")
	defer storage.Close()

	hub := NewHub("", storage, 168*60*60*1e9, 1.0, 10, 0)
	go hub.Run()
	defer hub.Close()

	client := &Client{
		hub:         hub,
		send:        make(chan []byte, 10),
		nonce:       "correct-nonce",
		rateLimiter: NewRateLimiter(1.0, 10),
	}

	envelope := map[string]json.RawMessage{
		"type":   json.RawMessage(`"auth"`),
		"nonce":  json.RawMessage(`"wrong-nonce"`),
		"pubkey": json.RawMessage(`"test"`),
	}

	hub.incoming <- &IncomingMessage{client: client, data: mustMarshal(envelope)}
	msg := <-client.send

	var resp map[string]string
	json.Unmarshal(msg, &resp)
	if resp["type"] != "auth_fail" {
		t.Errorf("auth with wrong nonce: type = %q, want auth_fail", resp["type"])
	}
	if resp["reason"] != "invalid_nonce" {
		t.Errorf("reason = %q, want invalid_nonce", resp["reason"])
	}
}

func TestHub_HandleAuth_InvalidUsageKey(t *testing.T) {
	storage, _ := NewStorage(t.TempDir() + "/test.db")
	defer storage.Close()

	hub := NewHub("secret", storage, 168*60*60*1e9, 1.0, 10, 0)
	go hub.Run()
	defer hub.Close()

	client := &Client{
		hub:         hub,
		send:        make(chan []byte, 10),
		nonce:       "nonce",
		rateLimiter: NewRateLimiter(1.0, 10),
	}

	envelope := map[string]json.RawMessage{
		"type":     json.RawMessage(`"auth"`),
		"nonce":    json.RawMessage(`"nonce"`),
		"pubkey":   json.RawMessage(`"pk"`),
		"usageKey": json.RawMessage(`"wrong"`),
	}

	hub.incoming <- &IncomingMessage{client: client, data: mustMarshal(envelope)}
	msg := <-client.send

	var resp map[string]string
	json.Unmarshal(msg, &resp)
	if resp["reason"] != "invalid_usage_key" {
		t.Errorf("reason = %q, want invalid_usage_key", resp["reason"])
	}
}

func TestHub_UnauthenticatedMessageIgnored(t *testing.T) {
	storage, _ := NewStorage(t.TempDir() + "/test.db")
	defer storage.Close()

	hub := NewHub("", storage, 168*60*60*1e9, 1.0, 10, 0)
	go hub.Run()
	defer hub.Close()

	client := &Client{
		hub:           hub,
		send:          make(chan []byte, 10),
		nonce:         "nonce",
		rateLimiter:   NewRateLimiter(1.0, 10),
		authenticated: false,
	}

	envelope := map[string]json.RawMessage{
		"type":   json.RawMessage(`"message"`),
		"roomId": json.RawMessage(`"room1"`),
	}

	hub.incoming <- &IncomingMessage{client: client, data: mustMarshal(envelope)}

	select {
	case <-client.send:
		t.Error("unauthenticated client should not receive response for non-auth message")
	default:
	}
}

func TestHub_ConnectionLimit(t *testing.T) {
	storage, _ := NewStorage(t.TempDir() + "/test.db")
	defer storage.Close()

	hub := NewHub("", storage, 168*60*60*1e9, 1.0, 10, 2)
	defer hub.Close()

	if !hub.canAcceptConn() {
		t.Error("should accept when under limit")
	}
	hub.incConn()
	hub.incConn()
	if hub.canAcceptConn() {
		t.Error("should reject when at limit")
	}
	hub.decConn()
	if !hub.canAcceptConn() {
		t.Error("should accept after decrement")
	}
}

func TestHub_InvalidUsername(t *testing.T) {
	storage, _ := NewStorage(t.TempDir() + "/test.db")
	defer storage.Close()

	hub := NewHub("", storage, 168*60*60*1e9, 1.0, 10, 0)
	go hub.Run()
	defer hub.Close()

	client := &Client{
		hub:         hub,
		send:        make(chan []byte, 10),
		nonce:       "nonce",
		rateLimiter: NewRateLimiter(1.0, 10),
	}

	envelope := map[string]json.RawMessage{
		"type":     json.RawMessage(`"auth"`),
		"nonce":    json.RawMessage(`"nonce"`),
		"pubkey":   json.RawMessage(`"pk"`),
		"username": json.RawMessage(`"bad user!"`),
	}

	hub.incoming <- &IncomingMessage{client: client, data: mustMarshal(envelope)}
	msg := <-client.send

	var resp map[string]string
	json.Unmarshal(msg, &resp)
	if resp["reason"] != "invalid_username" {
		t.Errorf("reason = %q, want invalid_username", resp["reason"])
	}
}

func TestIsValidUsername(t *testing.T) {
	tests := []struct {
		name  string
		valid bool
	}{
		{"alice", true},
		{"bob_123", true},
		{"", false},
		{"a b", false},
		{string(make([]byte, 65)), false},
	}
	for _, tt := range tests {
		if isValidUsername(tt.name) != tt.valid {
			t.Errorf("isValidUsername(%q) = %v, want %v", tt.name, !tt.valid, tt.valid)
		}
	}
}

func mustMarshal(v interface{}) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
