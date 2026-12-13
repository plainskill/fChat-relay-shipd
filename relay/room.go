// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 plainskill
package relay

import (
	"sync"
)

type Room struct {
	id          string
	subscribers map[*Client]struct{}
	mu          sync.RWMutex
}

func NewRoom(id string) *Room {
	return &Room{
		id:          id,
		subscribers: make(map[*Client]struct{}),
	}
}

func (r *Room) subscribe(client *Client) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.subscribers[client] = struct{}{}
}

func (r *Room) unsubscribe(client *Client) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.subscribers, client)
}

func (r *Room) subscriberPubkeys() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	pubkeys := make([]string, 0, len(r.subscribers))
	for c := range r.subscribers {
		if c.pubkey != "" {
			pubkeys = append(pubkeys, c.pubkey)
		}
	}
	return pubkeys
}

func (r *Room) isSubscriber(client *Client) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.subscribers[client]
	return ok
}

func (r *Room) broadcastExcept(data []byte, sender *Client) {
	r.mu.RLock()
	// Pre-allocate target slice
	targets := make([]*Client, 0, len(r.subscribers))
	for c := range r.subscribers {
		if c != sender && c.authenticated && !c.isClosed() {
			targets = append(targets, c)
		}
	}
	r.mu.RUnlock()

	for _, c := range targets {
		if !c.trySend(data) {
			// Channel full or closed — evict slow client outside the lock
			// and clear its room so it cannot keep sending/syncing into a
			// room it is no longer subscribed to.
			c.closeSend()
			c.roomID = ""
			r.mu.Lock()
			delete(r.subscribers, c)
			r.mu.Unlock()
		}
	}
}

func (r *Room) isEmpty() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.subscribers) == 0
}
