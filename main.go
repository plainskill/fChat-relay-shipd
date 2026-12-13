// fChat relay — standalone Shipd deployment.
//
// This is the relay from plainskill/fChat (relay/), packaged for shipd:
// it listens on $PORT (or -addr), stores its SQLite database under /data
// when that directory exists (shipd bind-mounts a persistent dir there),
// and accepts configuration from the environment so secrets can be passed
// via shipd deploy --env / .shipd.env instead of argv.
//
// Precedence for every setting: explicit flag > FCHAT_* env > default.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/plainskill/fchat-relay-shipd/relay"
)

func envFirst(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

func main() {
	addrFlag := flag.String("addr", "", "listen address (default: $FCHAT_ADDR, else :$PORT, else :8080)")
	dbFlag := flag.String("db", "", "SQLite database path (default: $FCHAT_DB, else /data/relay.db if /data exists, else relay.db)")
	usageKeyFlag := flag.String("usage-key", "", "require this key from clients (empty = open access); env FCHAT_USAGE_KEY")
	maxMsgAgeFlag := flag.Duration("max-msg-age", 168*time.Hour, "max message age before eviction; env FCHAT_MAX_MSG_AGE")
	msgRateFlag := flag.Float64("msg-rate", 1.0, "messages per second per client; env FCHAT_MSG_RATE")
	msgBurstFlag := flag.Int("msg-burst", 10, "message burst per client; env FCHAT_MSG_BURST")
	maxConnsFlag := flag.Int64("max-conns", 0, "max concurrent connections (0 = unlimited); env FCHAT_MAX_CONNS")
	trustedProxiesFlag := flag.Int("trusted-proxies", 0, "number of trusted reverse proxies (enables X-Forwarded-For trust); env FCHAT_TRUSTED_PROXIES")
	originsFlag := flag.String("allowed-origins", "", "comma-separated allowed origins (empty = allow all); env FCHAT_ALLOWED_ORIGINS")
	tlsCertFlag := flag.String("tls-cert", "", "TLS certificate path (enables HTTPS/WSS); env FCHAT_TLS_CERT")
	tlsKeyFlag := flag.String("tls-key", "", "TLS private key path (enables HTTPS/WSS); env FCHAT_TLS_KEY")
	flag.Parse()

	visited := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	// --- listen address -------------------------------------------------
	addr := *addrFlag
	if !visited["addr"] {
		switch {
		case envFirst("FCHAT_ADDR") != "":
			addr = envFirst("FCHAT_ADDR")
		case envFirst("PORT") != "":
			addr = ":" + envFirst("PORT")
		default:
			addr = ":8080"
		}
	}

	// --- database path --------------------------------------------------
	dbPath := *dbFlag
	if !visited["db"] {
		switch {
		case envFirst("FCHAT_DB", "DB_PATH") != "":
			dbPath = envFirst("FCHAT_DB", "DB_PATH")
		default:
			if st, err := os.Stat("/data"); err == nil && st.IsDir() {
				dbPath = "/data/relay.db"
			} else {
				dbPath = "relay.db"
			}
		}
	}

	// --- usage key / origins / TLS --------------------------------------
	usageKey := *usageKeyFlag
	if !visited["usage-key"] {
		usageKey = envFirst("FCHAT_USAGE_KEY", "USAGE_KEY")
	}
	origins := *originsFlag
	if !visited["allowed-origins"] {
		origins = envFirst("FCHAT_ALLOWED_ORIGINS", "ALLOWED_ORIGINS")
	}
	tlsCert := *tlsCertFlag
	if !visited["tls-cert"] {
		tlsCert = envFirst("FCHAT_TLS_CERT")
	}
	tlsKey := *tlsKeyFlag
	if !visited["tls-key"] {
		tlsKey = envFirst("FCHAT_TLS_KEY")
	}

	// --- numeric/duration settings --------------------------------------
	maxMsgAge := *maxMsgAgeFlag
	if !visited["max-msg-age"] {
		if v := envFirst("FCHAT_MAX_MSG_AGE"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				log.Fatalf("invalid FCHAT_MAX_MSG_AGE %q: %v", v, err)
			}
			maxMsgAge = d
		}
	}
	msgRate := *msgRateFlag
	if !visited["msg-rate"] {
		if v := envFirst("FCHAT_MSG_RATE"); v != "" {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				log.Fatalf("invalid FCHAT_MSG_RATE %q: %v", v, err)
			}
			msgRate = f
		}
	}
	msgBurst := *msgBurstFlag
	if !visited["msg-burst"] {
		if v := envFirst("FCHAT_MSG_BURST"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				log.Fatalf("invalid FCHAT_MSG_BURST %q: %v", v, err)
			}
			msgBurst = n
		}
	}
	maxConns := *maxConnsFlag
	if !visited["max-conns"] {
		if v := envFirst("FCHAT_MAX_CONNS"); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				log.Fatalf("invalid FCHAT_MAX_CONNS %q: %v", v, err)
			}
			maxConns = n
		}
	}
	trustedProxies := *trustedProxiesFlag
	if !visited["trusted-proxies"] {
		if v := envFirst("FCHAT_TRUSTED_PROXIES"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				log.Fatalf("invalid FCHAT_TRUSTED_PROXIES %q: %v", v, err)
			}
			trustedProxies = n
		}
	}

	// Fail fast on misconfiguration (parity with upstream main.go):
	// negative limits would deny everything, non-positive max age would
	// evict everything, and a lone TLS cert/key must not silently mean plaintext.
	if msgRate < 0 || msgBurst < 0 || maxConns < 0 || trustedProxies < 0 {
		log.Fatalf("invalid limits: msg-rate/msg-burst/max-conns/trusted-proxies must be >= 0")
	}
	if maxMsgAge <= 0 {
		log.Fatalf("invalid max message age %v: must be > 0", maxMsgAge)
	}
	if (tlsCert == "") != (tlsKey == "") {
		log.Fatalf("tls cert and key must be set together (refusing to silently fall back to plaintext)")
	}

	storage, err := relay.NewStorage(dbPath)
	if err != nil {
		log.Fatalf("failed to open database: %v", err)
	}
	defer storage.Close()

	var allowedOrigins []string
	if origins != "" {
		for _, o := range strings.Split(origins, ",") {
			if o = strings.TrimSpace(o); o != "" {
				allowedOrigins = append(allowedOrigins, o)
			}
		}
	}

	hub := relay.NewHub(usageKey, storage, maxMsgAge, msgRate, msgBurst, maxConns)
	go hub.Run()

	handler := relay.NewWebSocketHandler(hub, allowedOrigins, trustedProxies)

	mux := http.NewServeMux()
	// Root: shipd probes GET / for health (any HTTP response counts, but
	// say something useful anyway). Exact-path only — everything else 404s.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "fChat relay\n\nWebSocket endpoint: /ws/\nHealth check:     /health\nUpload:           /upload\n")
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
	mux.Handle("/ws/", handler)
	mux.HandleFunc("/upload", relay.NewUploadHandler(allowedOrigins, usageKey))

	server := &http.Server{
		Addr:    addr,
		Handler: mux,
		// Timeouts the upstream relay lacked. IdleTimeout does not apply
		// to hijacked WebSocket connections, so long-lived sockets are safe.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	useTLS := tlsCert != "" && tlsKey != ""

	go func() {
		log.Printf("fChat relay listening on %s (db: %s)", addr, dbPath)
		if usageKey != "" {
			log.Printf("usage key required")
		} else {
			log.Printf("no usage key configured — open access")
		}
		var err error
		if useTLS {
			log.Printf("TLS enabled")
			err = server.ListenAndServeTLS(tlsCert, tlsKey)
		} else {
			err = server.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	go hub.EvictLoop()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hub.Close()
	server.Shutdown(ctx)
}
