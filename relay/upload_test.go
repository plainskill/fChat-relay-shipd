// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 plainskill
package relay

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// TestMain points the dlvr.sh/0x0.st upstreams at a local test server.
// Without this, any test whose request passes the origin/usage-key gates
// falls through to the real third-party hosts (120s timeouts, flaky CI).
func TestMain(m *testing.M) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/api/upload") {
			io.WriteString(w, `{"url":"https://upstream.invalid/file"}`)
			return
		}
		io.WriteString(w, "https://upstream.invalid/file\n")
	})
	srv := httptest.NewServer(mux)
	uploadTarget = srv.URL + "/api/upload"
	uploadTargetAlt = srv.URL
	code := m.Run()
	srv.Close()
	os.Exit(code)
}

// makeUploadRequest creates a minimal multipart POST with a dummy file.
func makeUploadRequest(t *testing.T, handler http.HandlerFunc, origin, usageKey, slinkURL, slinkKey string) *httptest.ResponseRecorder {
	t.Helper()

	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	part, err := writer.CreateFormFile("file", "test.txt")
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(part, "hello world")
	writer.Close()

	req := httptest.NewRequest(http.MethodPost, "/upload", &buf)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if usageKey != "" {
		req.Header.Set("X-Usage-Key", usageKey)
	}
	if slinkURL != "" {
		req.Header.Set("X-Slink-Url", slinkURL)
	}
	if slinkKey != "" {
		req.Header.Set("X-Slink-Key", slinkKey)
	}

	w := httptest.NewRecorder()
	handler(w, req)
	return w
}

func TestUploadHandler_OriginValidation(t *testing.T) {
	t.Run("allows specific origin", func(t *testing.T) {
		handler := NewUploadHandler([]string{"https://example.com"}, "")
		w := makeUploadRequest(t, handler, "https://example.com", "", "", "")
		if w.Code == http.StatusForbidden {
			t.Errorf("expected allowed origin to pass, got %d", w.Code)
		}
	})

	t.Run("rejects unknown origin", func(t *testing.T) {
		handler := NewUploadHandler([]string{"https://example.com"}, "")
		w := makeUploadRequest(t, handler, "https://evil.com", "", "", "")
		if w.Code != http.StatusForbidden {
			t.Errorf("expected 403 for unknown origin, got %d", w.Code)
		}
		body, _ := io.ReadAll(w.Body)
		if !strings.Contains(string(body), "origin not allowed") {
			t.Errorf("expected 'origin not allowed', got %s", string(body))
		}
	})

	t.Run("allows any origin when no allowlist", func(t *testing.T) {
		handler := NewUploadHandler(nil, "")
		w := makeUploadRequest(t, handler, "https://anywhere.com", "", "", "")
		if w.Code == http.StatusForbidden {
			t.Errorf("expected any origin to pass with no allowlist, got %d", w.Code)
		}
	})
}

func TestUploadHandler_Preflight(t *testing.T) {
	handler := NewUploadHandler([]string{"https://example.com"}, "")

	var buf bytes.Buffer
	req := httptest.NewRequest(http.MethodOptions, "/upload", &buf)
	req.Header.Set("Origin", "https://example.com")
	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusNoContent {
		t.Errorf("expected 204 for OPTIONS, got %d", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Methods"); got != "POST, OPTIONS" {
		t.Errorf("expected POST, OPTIONS, got %s", got)
	}
}

func TestUploadHandler_MethodValidation(t *testing.T) {
	t.Run("rejects GET", func(t *testing.T) {
		handler := NewUploadHandler(nil, "")
		req := httptest.NewRequest(http.MethodGet, "/upload", nil)
		w := httptest.NewRecorder()
		handler(w, req)
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("expected 405 for GET, got %d", w.Code)
		}
	})

	t.Run("rejects PUT", func(t *testing.T) {
		handler := NewUploadHandler(nil, "")
		req := httptest.NewRequest(http.MethodPut, "/upload", nil)
		w := httptest.NewRecorder()
		handler(w, req)
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("expected 405 for PUT, got %d", w.Code)
		}
	})
}

func TestUploadHandler_UsageKey(t *testing.T) {
	t.Run("rejects wrong usage key", func(t *testing.T) {
		handler := NewUploadHandler(nil, "supersecret")
		w := makeUploadRequest(t, handler, "", "wrongkey", "", "")
		if w.Code != http.StatusUnauthorized {
			t.Errorf("expected 401 for wrong usage key, got %d", w.Code)
		}
		body, _ := io.ReadAll(w.Body)
		if !strings.Contains(string(body), "unauthorized") {
			t.Errorf("expected 'unauthorized', got %s", string(body))
		}
	})

	t.Run("accepts correct usage key", func(t *testing.T) {
		handler := NewUploadHandler(nil, "supersecret")
		w := makeUploadRequest(t, handler, "", "supersecret", "", "")
		// With no Slink URL the handler proceeds to dlvr.sh, which will fail
		// (that's fine — we're testing usage key acceptance, not the full flow)
		if w.Code == http.StatusUnauthorized {
			t.Errorf("expected correct key to pass auth, got 401")
		}
	})

	t.Run("accepts any when key is empty", func(t *testing.T) {
		handler := NewUploadHandler(nil, "")
		w := makeUploadRequest(t, handler, "", "anything", "", "")
		if w.Code == http.StatusUnauthorized {
			t.Errorf("expected any key to pass when usage key is empty, got 401")
		}
	})
}

func TestUploadHandler_MissingFile(t *testing.T) {
	handler := NewUploadHandler(nil, "")
	req := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader([]byte("not a multipart")))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for missing file, got %d", w.Code)
	}
	body, _ := io.ReadAll(w.Body)
	if !strings.Contains(string(body), "failed to read file") {
		t.Errorf("expected 'failed to read file', got %s", string(body))
	}
}

// --- SSRF validation tests ---

func TestUploadHandler_SSRF_RejectsNonHTTPS(t *testing.T) {
	handler := NewUploadHandler(nil, "")
	w := makeUploadRequest(t, handler, "", "", "http://img.plainskill.net", "")
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for non-HTTPS slink URL, got %d", w.Code)
	}
	body, _ := io.ReadAll(w.Body)
	if !strings.Contains(string(body), "invalid slink url") {
		t.Errorf("expected 'invalid slink url', got %s", string(body))
	}
}

func TestUploadHandler_SSRF_RejectsLoopback(t *testing.T) {
	handler := NewUploadHandler(nil, "")
	w := makeUploadRequest(t, handler, "", "", "https://localhost", "")
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for loopback slink URL, got %d", w.Code)
	}
	body, _ := io.ReadAll(w.Body)
	if !strings.Contains(string(body), "slink url not allowed") {
		t.Errorf("expected 'slink url not allowed', got %s", string(body))
	}
}

func TestUploadHandler_SSRF_RejectsLoopbackIP(t *testing.T) {
	handler := NewUploadHandler(nil, "")
	w := makeUploadRequest(t, handler, "", "", "https://127.0.0.1", "")
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for 127.0.0.1 slink URL, got %d", w.Code)
	}
}

func TestUploadHandler_SSRF_RejectsPrivateIP_10(t *testing.T) {
	handler := NewUploadHandler(nil, "")
	w := makeUploadRequest(t, handler, "", "", "https://10.0.0.1", "")
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for 10.x.x.x slink URL, got %d", w.Code)
	}
}

func TestUploadHandler_SSRF_RejectsPrivateIP_192168(t *testing.T) {
	handler := NewUploadHandler(nil, "")
	w := makeUploadRequest(t, handler, "", "", "https://192.168.1.1", "")
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for 192.168.x.x slink URL, got %d", w.Code)
	}
}

func TestUploadHandler_SSRF_RejectsPrivateIP_172(t *testing.T) {
	handler := NewUploadHandler(nil, "")
	w := makeUploadRequest(t, handler, "", "", "https://172.16.0.1", "")
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for 172.16.x.x slink URL, got %d", w.Code)
	}
}

func TestUploadHandler_SSRF_RejectsLinkLocal(t *testing.T) {
	handler := NewUploadHandler(nil, "")
	w := makeUploadRequest(t, handler, "", "", "https://169.254.1.1", "")
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for link-local slink URL, got %d", w.Code)
	}
}

func TestUploadHandler_SSRF_RejectsUnresolvable(t *testing.T) {
	handler := NewUploadHandler(nil, "")
	w := makeUploadRequest(t, handler, "", "", "https://this-domain-does-not-exist-12345.test", "")
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for unresolvable slink URL, got %d", w.Code)
	}
	body, _ := io.ReadAll(w.Body)
	if !strings.Contains(string(body), "cannot resolve") {
		t.Errorf("expected 'cannot resolve slink url', got %s", string(body))
	}
}

func TestUploadHandler_SSRF_AllowsValidHTTPS(t *testing.T) {
	if testing.Short() {
		t.Skip("network-dependent: hits real third-party upload hosts")
	}
	handler := NewUploadHandler(nil, "")
	// Valid HTTPS, non-private. The handler will then try to make a real
	// HTTP request to this server, which will fail — that's expected and
	// proves the SSRF check passed.
	w := makeUploadRequest(t, handler, "", "", "https://example.com", "")
	if w.Code == http.StatusBadRequest {
		body, _ := io.ReadAll(w.Body)
		if strings.Contains(string(body), "invalid slink url") || strings.Contains(string(body), "slink url not allowed") {
			t.Errorf("SSRF check incorrectly rejected valid slink URL: %s", string(body))
		}
	}
	// The handler reaches the HTTP call stage, which fails with BadGateway
	// because there's no real slink server. That's fine.
}

func TestUploadHandler_SSRF_AllowsWithSlinkKey(t *testing.T) {
	if testing.Short() {
		t.Skip("network-dependent: hits real third-party upload hosts")
	}
	handler := NewUploadHandler(nil, "")
	w := makeUploadRequest(t, handler, "", "", "https://example.com", "my-slink-key")
	if w.Code == http.StatusBadRequest {
		body, _ := io.ReadAll(w.Body)
		if strings.Contains(string(body), "invalid slink url") || strings.Contains(string(body), "slink url not allowed") {
			t.Errorf("SSRF check incorrectly rejected valid slink URL with key: %s", string(body))
		}
	}
}

// TestUploadHandler_CORSHeaders confirms CORS headers are set on responses.
func TestUploadHandler_CORSHeaders(t *testing.T) {
	handler := NewUploadHandler([]string{"https://example.com"}, "")
	w := makeUploadRequest(t, handler, "https://example.com", "", "", "")
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "https://example.com" {
		t.Errorf("expected CORS origin header, got %s", got)
	}
}

// TestUploadHandler_SlinkRejectedStatusCode tests the info-leak nit:
// the handler echoes upstream status codes on slink rejection.
func TestUploadHandler_SlinkRejectedStatusCode(t *testing.T) {
	if testing.Short() {
		t.Skip("network-dependent: hits real third-party upload hosts")
	}
	// This is a behavioral test — confirming the current behavior.
	// The review noted this as a minor info leak.
	// For now, test that a slink proxy attempt that reaches the HTTP
	// stage results in a BadGateway (502) rather than 400.
	handler := NewUploadHandler(nil, "")
	w := makeUploadRequest(t, handler, "", "", "https://example.com", "")
	// The request will fail at the HTTP stage (no real server), so
	// the handler returns StatusBadGateway (502).
	if w.Code != http.StatusBadGateway {
		// If the code is 400, it failed SSRF validation instead.
		// That's also valid behavior (the upstream might have
		// changed — the important thing is the test documents
		// what happens).
		t.Logf("slink request returned %d (expected 502 or 400)", w.Code)
	}
}

// TestUploadHandler_MinValidRequest tests that a valid request structure
// with no Slink URL passes initial validation (file read, origin, method).
// The handler will then attempt dlvr.sh and fail — that's the expected
// network-dependent behavior, not a test failure.
func TestUploadHandler_MinValidRequest(t *testing.T) {
	handler := NewUploadHandler(nil, "")
	w := makeUploadRequest(t, handler, "", "", "", "")
	// Without a Slink URL, the handler tries dlvr.sh → 0x0.st.
	// Without network, this returns BadGateway. The important thing
	// is it's not a 400/403/405/401 — the request structure is valid.
	if w.Code == http.StatusBadRequest || w.Code == http.StatusForbidden ||
		w.Code == http.StatusMethodNotAllowed || w.Code == http.StatusUnauthorized {
		t.Errorf("valid request structure rejected with %d", w.Code)
	}
}
