// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 plainskill
package relay

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func tempDB(t *testing.T) *Storage {
	t.Helper()
	dir := t.TempDir()
	s, err := NewStorage(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("NewStorage() error: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestStoreForSubscribers(t *testing.T) {
	s := tempDB(t)
	data := json.RawMessage(`{"text":"hello"}`)
	s.StoreForSubscribers([]string{"user1", "user2"}, "room1", data, 1000)

	msgs, err := s.GetMessages("user1", "room1", 0)
	if err != nil {
		t.Fatalf("GetMessages() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Errorf("user1 messages = %d, want 1", len(msgs))
	}

	msgs2, err := s.GetMessages("user2", "room1", 0)
	if err != nil {
		t.Fatalf("GetMessages() error: %v", err)
	}
	if len(msgs2) != 1 {
		t.Errorf("user2 messages = %d, want 1", len(msgs2))
	}
}

func TestGetMessages_SinceFilter(t *testing.T) {
	s := tempDB(t)
	d1 := json.RawMessage(`{"text":"old"}`)
	d2 := json.RawMessage(`{"text":"new"}`)
	s.StoreForSubscribers([]string{"user1"}, "room1", d1, 1000)
	s.StoreForSubscribers([]string{"user1"}, "room1", d2, 2000)

	msgs, err := s.GetMessages("user1", "room1", 1500)
	if err != nil {
		t.Fatalf("GetMessages() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Errorf("messages since 1500 = %d, want 1", len(msgs))
	}
}

func TestGetMessages_DifferentRooms(t *testing.T) {
	s := tempDB(t)
	d1 := json.RawMessage(`{"text":"room1"}`)
	d2 := json.RawMessage(`{"text":"room2"}`)
	s.StoreForSubscribers([]string{"user1"}, "room1", d1, 1000)
	s.StoreForSubscribers([]string{"user1"}, "room2", d2, 1000)

	msgs, err := s.GetMessages("user1", "room1", 0)
	if err != nil {
		t.Fatalf("GetMessages() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Errorf("room1 messages = %d, want 1", len(msgs))
	}
}

func TestGetMessages_NoResults(t *testing.T) {
	s := tempDB(t)
	msgs, err := s.GetMessages("nobody", "room1", 0)
	if err != nil {
		t.Fatalf("GetMessages() error: %v", err)
	}
	if len(msgs) != 0 {
		t.Errorf("messages = %d, want 0", len(msgs))
	}
}

func TestEvictOlderThan(t *testing.T) {
	s := tempDB(t)
	old := json.RawMessage(`{"text":"old"}`)
	recent := json.RawMessage(`{"text":"recent"}`)

	oldTs := time.Now().Add(-2 * time.Hour).UnixMilli()
	recentTs := time.Now().Add(-10 * time.Minute).UnixMilli()

	s.StoreForSubscribers([]string{"user1"}, "room1", old, oldTs)
	s.StoreForSubscribers([]string{"user1"}, "room1", recent, recentTs)

	n, err := s.EvictOlderThan(1 * time.Hour)
	if err != nil {
		t.Fatalf("EvictOlderThan() error: %v", err)
	}
	if n != 1 {
		t.Errorf("evicted = %d, want 1", n)
	}

	msgs, _ := s.GetMessages("user1", "room1", 0)
	if len(msgs) != 1 {
		t.Errorf("messages after eviction = %d, want 1", len(msgs))
	}
}

// Offline delivery: a member who subscribed earlier (and is now offline)
// must still receive messages stored for the room's known members.
func TestRememberMember_OfflineDelivery(t *testing.T) {
	s := tempDB(t)
	s.RememberMember("room1", "offline-user")
	s.RememberMember("room1", "offline-user") // idempotent
	s.RememberMember("room1", "sender")

	members := s.GetMembers("room1")
	if len(members) != 2 {
		t.Fatalf("GetMembers = %v, want 2 members", members)
	}

	// Sender sends while offline-user is not subscribed anywhere; the hub
	// stores for GetMembers(room) — simulate that recipient list here.
	s.StoreForSubscribers(members, "room1", json.RawMessage(`{"text":"while offline"}`), 1000)

	msgs, err := s.GetMessages("offline-user", "room1", 0)
	if err != nil {
		t.Fatalf("GetMessages() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("offline member messages = %d, want 1 (offline delivery)", len(msgs))
	}

	// A pubkey that never joined gets nothing.
	msgs, _ = s.GetMessages("never-joined", "room1", 0)
	if len(msgs) != 0 {
		t.Errorf("non-member messages = %d, want 0", len(msgs))
	}
}

func TestStoreForSubscribers_SingleWrite(t *testing.T) {
	s := tempDB(t)
	data := json.RawMessage(`{"text":"single"}`)
	s.StoreForSubscribers([]string{"a", "b", "c"}, "room1", data, 1000)

	var count int
	err := s.db.QueryRow("SELECT COUNT(*) FROM messages WHERE room_id = ?", "room1").Scan(&count)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Errorf("message rows = %d, want 1 (single copy)", count)
	}

	var inboxCount int
	err = s.db.QueryRow("SELECT COUNT(*) FROM inboxes WHERE room_id = ?", "room1").Scan(&inboxCount)
	if err != nil {
		t.Fatal(err)
	}
	if inboxCount != 3 {
		t.Errorf("inbox rows = %d, want 3", inboxCount)
	}
}
