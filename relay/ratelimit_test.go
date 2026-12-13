// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 plainskill
package relay

import (
	"testing"
	"time"
)

func TestRateLimiter_AllowsBurst(t *testing.T) {
	rl := NewRateLimiter(1.0, 5)
	for i := 0; i < 5; i++ {
		if !rl.Allow() {
			t.Errorf("Allow() = false on request %d, want true within burst", i+1)
		}
	}
	if rl.Allow() {
		t.Error("Allow() = true after burst exhausted, want false")
	}
}

func TestRateLimiter_Replenishes(t *testing.T) {
	rl := NewRateLimiter(1000.0, 1)
	if !rl.Allow() {
		t.Error("first Allow() = false, want true")
	}
	if rl.Allow() {
		t.Error("second Allow() = true immediately, want false")
	}
	time.Sleep(2 * time.Millisecond)
	if !rl.Allow() {
		t.Error("Allow() = false after refill period, want true")
	}
}

func TestRateLimiter_ZeroBurst(t *testing.T) {
	rl := NewRateLimiter(1.0, 0)
	if rl.Allow() {
		t.Error("Allow() = true with zero burst, want false")
	}
}

func TestRateLimiter_CapsAtMax(t *testing.T) {
	rl := NewRateLimiter(1.0, 3)
	time.Sleep(10 * time.Millisecond)
	for i := 0; i < 3; i++ {
		if !rl.Allow() {
			t.Errorf("Allow() = false on request %d, want true", i+1)
		}
	}
	if rl.Allow() {
		t.Error("Allow() = true beyond max tokens")
	}
}
