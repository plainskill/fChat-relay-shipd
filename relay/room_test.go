// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 plainskill
package relay

import (
	"testing"
)

func TestRoom_SubscribeUnsubscribe(t *testing.T) {
	room := NewRoom("test")
	c1 := &Client{pubkey: "user1", authenticated: true}
	c2 := &Client{pubkey: "user2", authenticated: true}

	room.subscribe(c1)
	room.subscribe(c2)

	pk := room.subscriberPubkeys()
	if len(pk) != 2 {
		t.Errorf("subscribers = %d, want 2", len(pk))
	}

	room.unsubscribe(c1)
	pk = room.subscriberPubkeys()
	if len(pk) != 1 {
		t.Errorf("subscribers after unsubscribe = %d, want 1", len(pk))
	}
}

func TestRoom_BroadcastExcept(t *testing.T) {
	room := NewRoom("test")
	sender := &Client{pubkey: "sender", authenticated: true, send: make(chan []byte, 10)}
	receiver := &Client{pubkey: "receiver", authenticated: true, send: make(chan []byte, 10)}

	room.subscribe(sender)
	room.subscribe(receiver)

	data := []byte(`{"type":"message"}`)
	room.broadcastExcept(data, sender)

	select {
	case msg := <-receiver.send:
		if string(msg) != string(data) {
			t.Errorf("received = %q, want %q", msg, data)
		}
	default:
		t.Error("receiver did not get message")
	}

	select {
	case <-sender.send:
		t.Error("sender should not receive its own message")
	default:
	}
}

func TestRoom_BroadcastSlowClient(t *testing.T) {
	room := NewRoom("test")
	sender := &Client{pubkey: "sender", authenticated: true, send: make(chan []byte, 10)}
	slowClient := &Client{pubkey: "slow", authenticated: true, send: make(chan []byte, 0)}

	room.subscribe(sender)
	room.subscribe(slowClient)

	room.broadcastExcept([]byte(`{"type":"message"}`), sender)

	if !room.isEmpty() {
		pk := room.subscriberPubkeys()
		for _, p := range pk {
			if p == "slow" {
				t.Error("slow client should have been unsubscribed")
			}
		}
	}
}

func TestRoom_IsEmpty(t *testing.T) {
	room := NewRoom("test")
	if !room.isEmpty() {
		t.Error("new room should be empty")
	}
	c := &Client{pubkey: "user1", authenticated: true}
	room.subscribe(c)
	if room.isEmpty() {
		t.Error("room with subscriber should not be empty")
	}
}

func TestClient_CloseSendIdempotent(t *testing.T) {
	c := &Client{send: make(chan []byte, 10)}
	c.closeSend()
	c.closeSend()
	c.closeSend()
}
