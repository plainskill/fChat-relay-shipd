// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 plainskill
package relay

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const maxAuthAttempts = 5

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
var roomIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

func isValidUsername(name string) bool {
	return utf8.RuneCountInString(name) >= 1 && utf8.RuneCountInString(name) <= 64 && usernameRe.MatchString(name)
}

func isValidRoomID(roomID string) bool {
	return roomIDRe.MatchString(roomID)
}

type ipRateEntry struct {
	limiter  *RateLimiter
	lastSeen time.Time
}

type IncomingMessage struct {
	client *Client
	data   []byte
}

type Hub struct {
	usageKey  string
	storage   *Storage
	maxMsgAge time.Duration
	msgRate   float64
	msgBurst  int
	maxConns  int64

	rooms   map[string]*Room
	roomsMu sync.RWMutex

	connCount  atomic.Int64
	unregister chan *Client
	incoming   chan *IncomingMessage

	ipRateLimits map[string]*ipRateEntry
	ipMu         sync.Mutex

	storageWg  sync.WaitGroup
	closeCh    chan struct{}
	done       chan struct{} // closed on Close; releases pump goroutines
	runDone    chan struct{} // closed when Run returns
	runStarted atomic.Bool
	closeOnce  sync.Once

	// syncLimiters is per-pubkey (survives reconnects); only touched by
	// the Hub goroutine in handleSyncRequest.
	syncLimiters map[string]*RateLimiter
}

func NewHub(usageKey string, storage *Storage, maxMsgAge time.Duration, msgRate float64, msgBurst int, maxConns int64) *Hub {
	return &Hub{
		usageKey:     usageKey,
		storage:      storage,
		maxMsgAge:    maxMsgAge,
		msgRate:      msgRate,
		msgBurst:     msgBurst,
		maxConns:     maxConns,
		rooms:        make(map[string]*Room),
		unregister:   make(chan *Client),
		incoming:     make(chan *IncomingMessage, sendBufSize),
		ipRateLimits: make(map[string]*ipRateEntry),
		closeCh:      make(chan struct{}),
		done:         make(chan struct{}),
		runDone:      make(chan struct{}),
		syncLimiters: make(map[string]*RateLimiter),
	}
}

func (h *Hub) canAcceptConn() bool {
	if h.maxConns <= 0 {
		return true
	}
	return h.connCount.Load() < h.maxConns
}

func (h *Hub) incConn() {
	h.connCount.Add(1)
}

// tryIncConn atomically reserves a connection slot (CAS loop) so concurrent
// handshakes cannot overshoot maxConns between check and increment.
func (h *Hub) tryIncConn() bool {
	if h.maxConns <= 0 {
		h.connCount.Add(1)
		return true
	}
	for {
		cur := h.connCount.Load()
		if cur >= h.maxConns {
			return false
		}
		if h.connCount.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (h *Hub) decConn() {
	h.connCount.Add(-1)
}

func (h *Hub) checkIPRateLimit(ip string) bool {
	h.ipMu.Lock()
	defer h.ipMu.Unlock()

	entry, ok := h.ipRateLimits[ip]
	if !ok {
		entry = &ipRateEntry{limiter: NewRateLimiter(2.0, 20), lastSeen: time.Now()}
		h.ipRateLimits[ip] = entry
	}
	entry.lastSeen = time.Now()
	return entry.limiter.Allow()
}

func (h *Hub) evictStaleIPRateLimits() {
	h.ipMu.Lock()
	defer h.ipMu.Unlock()
	cutoff := time.Now().Add(-10 * time.Minute)
	for ip, entry := range h.ipRateLimits {
		if entry.lastSeen.Before(cutoff) {
			delete(h.ipRateLimits, ip)
		}
	}
}

func (h *Hub) Close() {
	h.closeOnce.Do(func() {
		close(h.closeCh)
		close(h.done)
		// Drop every live client so pumps exit instead of leaking.
		h.roomsMu.RLock()
		for _, room := range h.rooms {
			room.mu.RLock()
			for c := range room.subscribers {
				c.terminate()
			}
			room.mu.RUnlock()
		}
		h.roomsMu.RUnlock()
	})
	// Wait for Run to stop accepting work before waiting on storage:
	// storageWg.Add happens only on the Run goroutine, so after runDone
	// no Add can race this Wait.
	if h.runStarted.Load() {
		<-h.runDone
	}
	h.storageWg.Wait()
}

func (h *Hub) Run() {
	h.runStarted.Store(true)
	defer close(h.runDone)
	for {
		select {
		case client := <-h.unregister:
			h.handleUnregister(client)
		case msg := <-h.incoming:
			h.handleMessage(msg)
		case <-h.closeCh:
			return
		}
	}
}

func (h *Hub) EvictLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			h.evictEmptyRooms()
			h.evictStaleIPRateLimits()
			n, err := h.storage.EvictOlderThan(h.maxMsgAge)
			if err == nil && n > 0 {
				log.Printf("evicted %d old messages", n)
			}
		case <-h.closeCh:
			return
		}
	}
}

func (h *Hub) handleUnregister(client *Client) {
	if client.roomID != "" {
		h.roomsMu.RLock()
		if room, ok := h.rooms[client.roomID]; ok {
			room.unsubscribe(client)
		}
		h.roomsMu.RUnlock()
	}
	client.closeSend()
	h.decConn()
}

func (h *Hub) sendToClient(client *Client, data []byte) {
	client.trySend(data)
}

// authFail counts a failed auth attempt, reports it, rotates the nonce for
// another try, and terminates the connection after maxAuthAttempts.
func (h *Hub) authFail(client *Client, reason string) {
	client.authAttempts++
	resp, _ := json.Marshal(map[string]string{"type": "auth_fail", "reason": reason})
	h.sendToClient(client, resp)
	if client.authAttempts >= maxAuthAttempts {
		client.terminate()
		return
	}
	if nonce, err := GenerateNonce(); err == nil {
		client.nonce = nonce
		challengeMsg, _ := json.Marshal(map[string]string{"type": "challenge", "nonce": nonce})
		h.sendToClient(client, challengeMsg)
	}
}

func (h *Hub) handleMessage(msg *IncomingMessage) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(msg.data, &envelope); err != nil {
		return
	}

	var msgType string
	if t, ok := envelope["type"]; ok {
		if err := json.Unmarshal(t, &msgType); err != nil {
			return
		}
	}

	if !msg.client.authenticated {
		if msgType == "auth" {
			// Bound pre-auth work on the Hub goroutine: without this, one
			// unauthenticated connection could flood ECDSA verifications
			// and stall every authenticated client.
			if msg.client.authLimiter != nil && !msg.client.authLimiter.Allow() {
				msg.client.terminate()
				return
			}
			h.handleAuth(msg.client, envelope)
		}
		return
	}

	if msg.client.rateLimiter != nil && !msg.client.rateLimiter.Allow() {
		resp, _ := json.Marshal(map[string]string{"type": "rate_limited"})
		h.sendToClient(msg.client, resp)
		return
	}

	switch msgType {
	case "subscribe":
		h.handleSubscribe(msg.client, envelope)
	case "message":
		h.handleRoomMessage(msg.client, envelope)
	case "read_receipt":
		h.handleReadReceipt(msg.client, envelope)
	case "read_receipt_request":
		h.handleReadReceiptRequest(msg.client, envelope)
	case "sync_request":
		h.handleSyncRequest(msg.client, envelope)
	case "unsubscribe":
		h.handleUnsubscribe(msg.client)
	}
}

func (h *Hub) handleAuth(client *Client, envelope map[string]json.RawMessage) {
	var pubkey, username, sig, nonce, usageKey string
	if v, ok := envelope["pubkey"]; ok {
		if err := json.Unmarshal(v, &pubkey); err != nil {
			h.authFail(client, "invalid_pubkey")
			return
		}
	}
	if v, ok := envelope["username"]; ok {
		if err := json.Unmarshal(v, &username); err != nil {
			h.authFail(client, "invalid_username")
			return
		}
	}
	if v, ok := envelope["sig"]; ok {
		if err := json.Unmarshal(v, &sig); err != nil {
			h.authFail(client, "invalid_sig")
			return
		}
	}
	if v, ok := envelope["nonce"]; ok {
		if err := json.Unmarshal(v, &nonce); err != nil {
			h.authFail(client, "invalid_nonce")
			return
		}
	}
	if v, ok := envelope["usageKey"]; ok {
		if err := json.Unmarshal(v, &usageKey); err != nil {
			h.authFail(client, "invalid_usage_key")
			return
		}
	}

	if nonce != client.nonce {
		h.authFail(client, "invalid_nonce")
		return
	}

	if h.usageKey != "" && subtle.ConstantTimeCompare([]byte(usageKey), []byte(h.usageKey)) != 1 {
		h.authFail(client, "invalid_usage_key")
		return
	}

	if !isValidUsername(username) {
		h.authFail(client, "invalid_username")
		return
	}

	if !VerifySignature(pubkey, sig, nonce) {
		h.authFail(client, "invalid_signature")
		return
	}

	canonical, ok := CanonicalPubkey(pubkey)
	if !ok {
		h.authFail(client, "invalid_pubkey")
		return
	}
	client.markAuthenticated()
	client.pubkey = canonical
	client.username = username

	resp, _ := json.Marshal(map[string]string{"type": "auth_ok"})
	h.sendToClient(client, resp)
	log.Printf("client authenticated: %s (%s)", username, canonical[:16])
}

func (h *Hub) handleSubscribe(client *Client, envelope map[string]json.RawMessage) {
	var roomID string
	if v, ok := envelope["roomId"]; ok {
		if err := json.Unmarshal(v, &roomID); err != nil || roomID == "" {
			return
		}
	}
	if roomID == "" || !isValidRoomID(roomID) {
		return
	}

	if client.roomID != "" && client.roomID != roomID {
		h.roomsMu.RLock()
		if oldRoom, ok := h.rooms[client.roomID]; ok {
			oldRoom.unsubscribe(client)
		}
		h.roomsMu.RUnlock()
	}

	client.roomID = roomID
	room := h.getOrCreateRoom(roomID)
	room.subscribe(client)
	// Persist membership so messages sent while this peer is offline are
	// still stored for them and delivered on their next sync.
	h.storage.RememberMember(roomID, client.pubkey)

	req, _ := json.Marshal(map[string]string{"type": "read_receipt_request", "roomId": roomID})
	room.broadcastExcept(req, client)
}

func (h *Hub) handleRoomMessage(client *Client, envelope map[string]json.RawMessage) {
	if client.roomID == "" {
		return
	}

	var message json.RawMessage
	if m, ok := envelope["message"]; ok {
		message = m
	} else {
		message = envelope["data"]
	}

	h.roomsMu.RLock()
	room, ok := h.rooms[client.roomID]
	h.roomsMu.RUnlock()
	if !ok || !room.isSubscriber(client) {
		return
	}

	var msgTs struct {
		Ts int64 `json:"ts"`
	}
	json.Unmarshal(message, &msgTs)
	now := time.Now().UnixMilli()
	if msgTs.Ts == 0 {
		msgTs.Ts = now
	} else {
		const maxFutureDrift = 5 * 60 * 1000
		const maxPastDrift = 60 * 60 * 1000 // 1h (was 24h: backdating evaded sync/eviction)
		if msgTs.Ts > now+maxFutureDrift || msgTs.Ts < now-maxPastDrift {
			return
		}
	}

	roomID := client.roomID
	// Recipients = current subscribers ∪ every pubkey that has ever
	// joined this room. The latter is what makes offline delivery work:
	// a member who was offline at send time still gets an inbox copy and
	// fetches it on their next sync_request.
	recipientSet := make(map[string]struct{})
	for _, pk := range room.subscriberPubkeys() {
		recipientSet[pk] = struct{}{}
	}
	for _, pk := range h.storage.GetMembers(roomID) {
		recipientSet[pk] = struct{}{}
	}
	subscriberPubkeys := make([]string, 0, len(recipientSet))
	for pk := range recipientSet {
		subscriberPubkeys = append(subscriberPubkeys, pk)
	}
	h.storageWg.Add(1)
	go func() {
		defer h.storageWg.Done()
		// Store under the *server* receipt timestamp so client-supplied
		// ts cannot break sync ordering, since-filtering, or eviction.
		// The payload (and its client ts) is stored verbatim.
		h.storage.StoreForSubscribers(subscriberPubkeys, roomID, message, now)
	}()

	broadcast, _ := json.Marshal(map[string]interface{}{
		"type":    "message",
		"roomId":  client.roomID,
		"from":    client.pubkey,
		"message": json.RawMessage(message),
	})

	room.broadcastExcept(broadcast, client)
}

func (h *Hub) handleReadReceipt(client *Client, envelope map[string]json.RawMessage) {
	if client.roomID == "" {
		return
	}

	h.roomsMu.RLock()
	room, ok := h.rooms[client.roomID]
	h.roomsMu.RUnlock()
	if !ok || !room.isSubscriber(client) {
		return
	}

	forward := make(map[string]interface{})
	forward["type"] = "read_receipt"
	forward["roomId"] = client.roomID
	forward["from"] = client.pubkey
	for k, v := range envelope {
		// Trusted fields are stamped above; never let the sender's copy win.
		if k != "type" && k != "from" && k != "roomId" {
			forward[k] = json.RawMessage(v)
		}
	}

	broadcast, _ := json.Marshal(forward)
	room.broadcastExcept(broadcast, client)
}

func (h *Hub) handleReadReceiptRequest(client *Client, envelope map[string]json.RawMessage) {
	if client.roomID == "" {
		return
	}
	resp, _ := json.Marshal(map[string]string{"type": "read_receipt_request", "roomId": client.roomID})
	h.sendToClient(client, resp)
}

func (h *Hub) handleSyncRequest(client *Client, envelope map[string]json.RawMessage) {
	if client.roomID == "" {
		return
	}

	// Per-connection limiter, plus a per-pubkey limiter that survives
	// reconnects (a fresh connection used to reset the burst allowance).
	if client.syncLimiter != nil && !client.syncLimiter.Allow() {
		resp, _ := json.Marshal(map[string]string{"type": "rate_limited", "reason": "sync rate limited"})
		h.sendToClient(client, resp)
		return
	}
	if client.pubkey != "" {
		lim, ok := h.syncLimiters[client.pubkey]
		if !ok {
			lim = NewRateLimiter(0.2, 3)
			h.syncLimiters[client.pubkey] = lim
		}
		if !lim.Allow() {
			resp, _ := json.Marshal(map[string]string{"type": "rate_limited", "reason": "sync rate limited"})
			h.sendToClient(client, resp)
			return
		}
	}

	var roomID string
	var since int64
	if v, ok := envelope["roomId"]; ok {
		if err := json.Unmarshal(v, &roomID); err != nil {
			return
		}
	}
	if roomID != "" && roomID != client.roomID {
		return
	}
	if v, ok := envelope["since"]; ok {
		if err := json.Unmarshal(v, &since); err != nil {
			return
		}
	}

	// DB query + marshal run off the Hub goroutine so a full-history sync
	// cannot stall subscribe/broadcast/unregister for everyone else.
	pubkey, roomIDForSync := client.pubkey, client.roomID
	go func() {
		messages, err := h.storage.GetMessages(pubkey, roomIDForSync, since)
		if err != nil {
			return
		}
		if messages == nil {
			messages = []json.RawMessage{}
		}
		resp, _ := json.Marshal(map[string]interface{}{
			"type":     "sync_response",
			"roomId":   roomIDForSync,
			"messages": messages,
		})
		h.sendToClient(client, resp)
	}()
}

func (h *Hub) handleUnsubscribe(client *Client) {
	if client.roomID != "" {
		h.roomsMu.RLock()
		if room, ok := h.rooms[client.roomID]; ok {
			room.unsubscribe(client)
		}
		h.roomsMu.RUnlock()
		client.roomID = ""
	}
}

func (h *Hub) getOrCreateRoom(roomID string) *Room {
	h.roomsMu.Lock()
	defer h.roomsMu.Unlock()

	if room, ok := h.rooms[roomID]; ok {
		return room
	}

	room := NewRoom(roomID)
	h.rooms[roomID] = room
	return room
}

func (h *Hub) evictEmptyRooms() {
	h.roomsMu.Lock()
	defer h.roomsMu.Unlock()

	for id, room := range h.rooms {
		if room.isEmpty() {
			delete(h.rooms, id)
		}
	}
}
