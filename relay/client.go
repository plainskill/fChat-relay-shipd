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
	if !h.hub.canAcceptConn() {
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}

	ip := h.extractIP(r)
	if !h.hub.checkIPRateLimit(ip) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}

	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("upgrade error: %v", err)
		return
	}

	h.hub.incConn()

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
			idx := len(parts) - h.trustedProxies
			if idx < 0 {
				idx = 0
			}
			return strings.TrimSpace(parts[idx])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type Client struct {
	hub           *Hub
	conn          *websocket.Conn
	send          chan []byte
	closeOnce     sync.Once
	closed        atomic.Bool
	nonce         string
	pubkey        string
	username      string
	roomID        string
	authenticated bool
	rateLimiter   *RateLimiter
	syncLimiter   *RateLimiter
}

func (c *Client) closeSend() {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.send)
	})
}

func (c *Client) isClosed() bool {
	return c.closed.Load()
}

func (c *Client) readPump() {
	defer func() {
		c.hub.unregister <- c
		c.conn.Close()
	}()

	c.conn.SetReadLimit(maxMessageSize)
	c.conn.SetReadDeadline(time.Now().Add(authTimeout))
	c.conn.SetPongHandler(func(string) error {
		c.conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	for {
		_, message, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseNormalClosure) {
				log.Printf("read error: %v", err)
			}
			break
		}

		if !c.authenticated {
			c.conn.SetReadDeadline(time.Now().Add(authTimeout))
		} else {
			c.conn.SetReadDeadline(time.Now().Add(pongWait))
		}

		msgCopy := make([]byte, len(message))
		copy(msgCopy, message)
		select {
		case c.hub.incoming <- &IncomingMessage{client: c, data: msgCopy}:
		default:
			go func() {
				c.hub.incoming <- &IncomingMessage{client: c, data: msgCopy}
			}()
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
