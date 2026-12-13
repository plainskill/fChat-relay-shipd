package relay

import (
	"encoding/json"
	"log"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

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

	storageWg sync.WaitGroup
	closeCh   chan struct{}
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
	close(h.closeCh)
	h.storageWg.Wait()
}

func (h *Hub) Run() {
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
	select {
	case client.send <- data:
	default:
		client.closeSend()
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
			h.handleAuth(msg.client, envelope)
		}
		return
	}

	if !msg.client.rateLimiter.Allow() {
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
			resp, _ := json.Marshal(map[string]string{"type": "auth_fail", "reason": "invalid_pubkey"})
			h.sendToClient(client, resp)
			return
		}
	}
	if v, ok := envelope["username"]; ok {
		if err := json.Unmarshal(v, &username); err != nil {
			resp, _ := json.Marshal(map[string]string{"type": "auth_fail", "reason": "invalid_username"})
			h.sendToClient(client, resp)
			return
		}
	}
	if v, ok := envelope["sig"]; ok {
		if err := json.Unmarshal(v, &sig); err != nil {
			resp, _ := json.Marshal(map[string]string{"type": "auth_fail", "reason": "invalid_sig"})
			h.sendToClient(client, resp)
			return
		}
	}
	if v, ok := envelope["nonce"]; ok {
		if err := json.Unmarshal(v, &nonce); err != nil {
			resp, _ := json.Marshal(map[string]string{"type": "auth_fail", "reason": "invalid_nonce"})
			h.sendToClient(client, resp)
			return
		}
	}
	if v, ok := envelope["usageKey"]; ok {
		if err := json.Unmarshal(v, &usageKey); err != nil {
			resp, _ := json.Marshal(map[string]string{"type": "auth_fail", "reason": "invalid_usage_key"})
			h.sendToClient(client, resp)
			return
		}
	}

	if nonce != client.nonce {
		resp, _ := json.Marshal(map[string]string{"type": "auth_fail", "reason": "invalid_nonce"})
		h.sendToClient(client, resp)
		return
	}

	if h.usageKey != "" && usageKey != h.usageKey {
		resp, _ := json.Marshal(map[string]string{"type": "auth_fail", "reason": "invalid_usage_key"})
		h.sendToClient(client, resp)
		return
	}

	if !isValidUsername(username) {
		resp, _ := json.Marshal(map[string]string{"type": "auth_fail", "reason": "invalid_username"})
		h.sendToClient(client, resp)
		return
	}

	if !VerifySignature(pubkey, sig, nonce) {
		resp, _ := json.Marshal(map[string]string{"type": "auth_fail", "reason": "invalid_signature"})
		h.sendToClient(client, resp)
		return
	}

	client.authenticated = true
	client.pubkey = pubkey
	client.username = username

	resp, _ := json.Marshal(map[string]string{"type": "auth_ok"})
	h.sendToClient(client, resp)
	log.Printf("client authenticated: %s (%s)", username, pubkey[:16])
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
	if !ok {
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
		const maxPastDrift = 24 * 60 * 60 * 1000
		if msgTs.Ts > now+maxFutureDrift || msgTs.Ts < now-maxPastDrift {
			return
		}
	}

	subscriberPubkeys := room.subscriberPubkeys()
	h.storageWg.Add(1)
	go func() {
		defer h.storageWg.Done()
		h.storage.StoreForSubscribers(subscriberPubkeys, client.roomID, message, msgTs.Ts)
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
	if !ok {
		return
	}

	forward := make(map[string]interface{})
	forward["type"] = "read_receipt"
	forward["roomId"] = client.roomID
	forward["from"] = client.pubkey
	for k, v := range envelope {
		if k != "type" {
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

	if !client.syncLimiter.Allow() {
		resp, _ := json.Marshal(map[string]string{"type": "rate_limited", "reason": "sync rate limited"})
		h.sendToClient(client, resp)
		return
	}

	var roomID string
	var since float64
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

	messages, err := h.storage.GetMessages(client.pubkey, client.roomID, int64(since))
	if err == nil {
		resp, _ := json.Marshal(map[string]interface{}{
			"type":     "sync_response",
			"roomId":   client.roomID,
			"messages": messages,
		})
		h.sendToClient(client, resp)
	}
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
