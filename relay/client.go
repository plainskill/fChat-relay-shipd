// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 plainskill
package relay

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	writeWait      = 10 * time.Second
	pongWait       = 60 * time.Second
	pingPeriod     = (pongWait * 9) / 10
	maxMessageSize = 1 << 20
	sendBufSize    = 1024
	authTimeout    = 30 * time.Second
)

type WebSocketHandler struct {
	hub            *Hub
	upgrader       websocket.Upgrader
	trustedProxies int
}

func NewWebSocketHandler(hub *Hub, allowedOrigins []string, trustedProxies int) *WebSocketHandler {
	allowed := make(map[string]bool)
	for _, o := range allowedOrigins {
		allowed[o] = true
	}

	checkOrigin := func(r *http.Request) bool {
		if len(allowed) == 0 {
			return true
		}
		origin := r.Header.Get("Origin")
		return allowed[origin]
	}

	return &WebSocketHandler{
		hub: hub,
		upgrader: websocket.Upgrader{
			ReadBufferSize:    16384,
			WriteBufferSize:   16384,
			CheckOrigin:       checkOrigin,
			EnableCompression: true,
		},
		trustedProxies: trustedProxies,
	}
}

func (h *WebSocketHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := h.extractIP(r)
	if !h.hub.checkIPRateLimit(ip) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}

	// Reserve a connection slot atomically *before* the upgrade so a burst
	// of simultaneous handshakes cannot overshoot maxConns (the old
	// load-then-increment check was TOCTOU).
	if !h.hub.tryIncConn() {
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}

	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		h.hub.decConn()
		log.Printf("upgrade error: %v", err)
		return
	}

	nonce, err := GenerateNonce()
	if err != nil {
		h.hub.decConn()
		conn.Close()
		return
	}

	client := &Client{
		hub:           h.hub,
		conn:          conn,
		send:          make(chan []byte, sendBufSize),
		nonce:         nonce,
		rateLimiter:   NewRateLimiter(h.hub.msgRate, h.hub.msgBurst),
		syncLimiter:   NewRateLimiter(0.2, 3), // max 3 sync requests per 15 seconds, per client
		authLimiter:   NewRateLimiter(1.0, 3), // pre-auth attempts: burst 3, then 1/s
		authDeadline:  time.Now().Add(authTimeout),
		authDone:      make(chan struct{}),
		authenticated: false,
	}

	challengeMsg, _ := json.Marshal(map[string]string{"type": "challenge", "nonce": nonce})
	client.send <- challengeMsg

	go client.writePump()
	go client.readPump()
}

func (h *WebSocketHandler) extractIP(r *http.Request) string {
	if h.trustedProxies > 0 {
		if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
			parts := strings.Split(fwd, ",")
			// Only trust the header when the chain is longer than the
			// configured proxy count; otherwise the first entry is
			// attacker-controlled and would reset per-IP rate limits.
			if len(parts) > h.trustedProxies {
				idx := len(parts) - h.trustedProxies
				return strings.TrimSpace(parts[idx])
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type Client struct {
	hub       *Hub
	conn      *websocket.Conn
	send      chan []byte
	sendMu    sync.Mutex
	closeOnce sync.Once
	closed    atomic.Bool
	nonce     string
	pubkey    string
	username  string
	roomID    string
	// authenticated is owned by the Hub goroutine (read/written only
	// there). readPump learns about auth via authDone instead of reading
	// this bool across goroutines.
	authenticated bool
	authDone      chan struct{}
	authDoneOnce  sync.Once
	authDeadline  time.Time
	authAttempts  int // Hub goroutine only
	authLimiter   *RateLimiter
	rateLimiter   *RateLimiter
	syncLimiter   *RateLimiter
}

func (c *Client) markAuthenticated() {
	c.authenticated = true
	if c.authDone != nil {
		c.authDoneOnce.Do(func() { close(c.authDone) })
	}
}

func (c *Client) isAuthenticated() bool {
	if c.authDone == nil {
		return c.authenticated
	}
	select {
	case <-c.authDone:
		return true
	default:
		return false
	}
}

// terminate forcibly drops the connection (failed-auth cap, auth limiter).
// Safe to call from the Hub goroutine; readPump's recv loop will exit and
// deliver the unregister.
func (c *Client) terminate() {
	c.closeSend()
	if c.conn != nil {
		c.conn.Close()
	}
}

func (c *Client) closeSend() {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.closeSendLocked()
}

// closeSendLocked closes the send channel; caller must hold sendMu.
func (c *Client) closeSendLocked() {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.send != nil {
			close(c.send)
		}
	})
}

// trySend queues data without ever sending on a closed channel. It reports
// false when the client is closed or its buffer is full (slow consumer),
// closing the send channel in the latter case.
func (c *Client) trySend(data []byte) bool {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.closed.Load() {
		return false
	}
	select {
	case c.send <- data:
		return true
	default:
		c.closeSendLocked()
		return false
	}
}

func (c *Client) isClosed() bool {
	return c.closed.Load()
}

func (c *Client) readPump() {
	defer func() {
		// Unbuffered unregister is consumed by Hub.Run; if the Hub has
		// already stopped (shutdown), don't block forever.
		select {
		case c.hub.unregister <- c:
		case <-c.hub.done:
		}
		c.conn.Close()
	}()

	c.conn.SetReadLimit(maxMessageSize)
	c.conn.SetPongHandler(func(string) error {
		c.conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	for {
		// Absolute deadline for unauthenticated connections: junk traffic
		// must not extend it (the old code reset a fresh 30s window on
		// every message, letting idle unauthenticated sockets live
		// forever). Authenticated clients get the pong window.
		if c.isAuthenticated() {
			c.conn.SetReadDeadline(time.Now().Add(pongWait))
		} else if !c.authDeadline.IsZero() {
			c.conn.SetReadDeadline(c.authDeadline)
		} else {
			c.conn.SetReadDeadline(time.Now().Add(authTimeout))
		}

		_, message, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseNormalClosure) {
				log.Printf("read error: %v", err)
			}
			break
		}

		msgCopy := make([]byte, len(message))
		copy(msgCopy, message)
		// Backpressure, not goroutine spawning: block until the Hub takes
		// the message (or shutdown). Overflow previously created one
		// blocked goroutine per message, each retaining up to 1 MiB.
		select {
		case c.hub.incoming <- &IncomingMessage{client: c, data: msgCopy}:
		case <-c.hub.done:
			return
		}
	}
}

func (c *Client) writePump() {
	ticker := time.NewTicker(pingPeriod)
	defer func() {
		ticker.Stop()
		c.conn.Close()
	}()

	for {
		select {
		case msg, ok := <-c.send:
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if !ok {
				c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				log.Printf("write error: %v", err)
				return
			}
		case <-ticker.C:
			if c.isClosed() {
				return
			}
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}
