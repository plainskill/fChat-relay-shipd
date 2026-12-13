// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 plainskill
package relay

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxUploadSize = 64 << 20

// Upstream targets are vars (not consts) so tests can point them at a
// local httptest server instead of the real third-party hosts.
var (
	uploadTarget    = "https://dlvr.sh/api/upload"
	uploadTargetAlt = "https://0x0.st"
)

func isPublicIP(ip net.IP) bool {
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified())
}

// pinnedTransport dials only IPs validated at request time: the hostname is
// resolved once, every resolved IP must be public, and the connection goes
// to a validated IP (TLS still verifies against the original hostname).
// This closes the DNS-rebinding gap where a validating lookup and the
// transport's own lookup could return different (private) addresses.
func pinnedTransport(hostname string) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", hostname)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if !isPublicIP(ip) {
					return nil, &net.OpError{Op: "dial", Err: errPinnedPrivate}
				}
			}
			if len(ips) == 0 {
				return nil, &net.OpError{Op: "dial", Err: errPinnedPrivate}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
		TLSClientConfig: &tls.Config{ServerName: hostname, MinVersion: tls.VersionTLS12},
	}
}

type pinnedError string

func (e pinnedError) Error() string { return string(e) }

const errPinnedPrivate = pinnedError("slink host resolves to a non-public address")

func NewUploadHandler(allowedOrigins []string, usageKey string) http.HandlerFunc {
	allowed := make(map[string]bool)
	for _, o := range allowedOrigins {
		allowed[o] = true
	}

	return func(w http.ResponseWriter, r *http.Request) {
		if len(allowed) > 0 {
			origin := r.Header.Get("Origin")
			if !allowed[origin] {
				w.Header().Set("Access-Control-Allow-Origin", "null")
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}

		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "X-Usage-Key, X-Slink-Url, X-Slink-Key")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if usageKey != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Usage-Key")), []byte(usageKey)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if len(allowed) > 0 {
			w.Header().Set("Vary", "Origin")
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize)

		file, header, err := r.FormFile("file")
		if err != nil {
			http.Error(w, "failed to read file", http.StatusBadRequest)
			return
		}
		// FormFile spills large parts to temp files; always clean them up
		// (registered before file.Close so LIFO order closes first).
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
		defer file.Close()

		// Slink proxy: client passes its own Slink instance URL + API key;
		// relay forwards server-side (bypasses browser CORS/CSRF limits).
		if slinkURL := strings.TrimRight(r.Header.Get("X-Slink-Url"), "/"); slinkURL != "" {
			// Validate the URL to prevent SSRF: must be HTTPS and not
			// point at loopback, private, or link-local addresses.
			parsed, err := url.Parse(slinkURL)
			if err != nil || parsed.Scheme != "https" || parsed.User != nil ||
				parsed.RawQuery != "" || parsed.Fragment != "" ||
				(parsed.Port() != "" && parsed.Port() != "443") {
				http.Error(w, "invalid slink url", http.StatusBadRequest)
				return
			}
			ips, err := net.LookupIP(parsed.Hostname())
			if err != nil {
				http.Error(w, "cannot resolve slink url", http.StatusBadRequest)
				return
			}
			for _, ip := range ips {
				if !isPublicIP(ip) {
					http.Error(w, "slink url not allowed", http.StatusBadRequest)
					return
				}
			}
			slinkKey := r.Header.Get("X-Slink-Key")
			pr, pw := io.Pipe()
			writer := multipart.NewWriter(pw)
			// Build the request before starting the writer goroutine: on a
			// construction error the goroutine would otherwise block forever
			// writing to a pipe nobody reads.
			req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, slinkURL+"/api/external/upload", pr)
			if err != nil {
				pw.Close()
				http.Error(w, "upload failed", http.StatusInternalServerError)
				return
			}
			go func() {
				defer pw.Close()
				defer writer.Close()
				part, err := writer.CreateFormFile("image", header.Filename)
				if err != nil {
					pw.CloseWithError(err)
					return
				}
				if _, err := io.Copy(part, file); err != nil {
					pw.CloseWithError(err)
					return
				}
			}()
			req.Header.Set("Content-Type", writer.FormDataContentType())
			// Slink enforces same-origin CSRF on POSTs; present as same-origin.
			req.Header.Set("Origin", slinkURL)
			req.Header.Set("Referer", slinkURL+"/")
			if slinkKey != "" {
				req.Header.Set("Authorization", "Bearer "+slinkKey)
			}
			client := &http.Client{
				Timeout:   120 * time.Second,
				Transport: pinnedTransport(parsed.Hostname()),
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			resp, err := client.Do(req)
			if err != nil {
				log.Printf("slink proxy error: %v", err)
				http.Error(w, "slink upload failed", http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
				log.Printf("slink returned %d: %s", resp.StatusCode, string(body))
				http.Error(w, "slink rejected upload", resp.StatusCode)
				return
			}
			var result struct {
				URL string `json:"url"`
			}
			if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&result) != nil || result.URL == "" {
				http.Error(w, "invalid slink response", http.StatusInternalServerError)
				return
			}
			// Slink returns a relative share-page path (e.g. "i/abcd"); resolve to full URL.
			fullURL := result.URL
			if !strings.HasPrefix(fullURL, "http") {
				fullURL = slinkURL + "/" + strings.TrimLeft(fullURL, "/")
			}
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(fullURL))
			return
		}

		pr, pw := io.Pipe()
		writer := multipart.NewWriter(pw)

		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, uploadTarget, pr)
		if err != nil {
			pw.Close()
			http.Error(w, "upload failed", http.StatusInternalServerError)
			return
		}
		go func() {
			defer pw.Close()
			defer writer.Close()
			part, err := writer.CreateFormFile("file", header.Filename)
			if err != nil {
				pw.CloseWithError(err)
				return
			}
			if _, err := io.Copy(part, file); err != nil {
				pw.CloseWithError(err)
				return
			}
		}()
		req.Header.Set("Content-Type", writer.FormDataContentType())
		req.Header.Set("Origin", "https://dlvr.sh")

		client := &http.Client{Timeout: 120 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("upload proxy error (dlvr.sh): %v", err)
		} else {
			if resp.StatusCode == http.StatusOK {
				defer resp.Body.Close()
				var result struct {
					URL string `json:"url"`
				}
				if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&result) == nil && result.URL != "" {
					w.Header().Set("Content-Type", "text/plain")
					w.Header().Set("X-Content-Type-Options", "nosniff")
					w.WriteHeader(http.StatusOK)
					w.Write([]byte(result.URL))
					return
				}
			}
			io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			log.Printf("dlvr.sh returned %d, trying 0x0.st", resp.StatusCode)
		}

		if _, err := file.Seek(0, io.SeekStart); err != nil {
			log.Printf("upload fallback seek failed: %v", err)
			http.Error(w, "upload failed", http.StatusInternalServerError)
			return
		}

		pr2, pw2 := io.Pipe()
		writer2 := multipart.NewWriter(pw2)
		req2, err := http.NewRequestWithContext(r.Context(), http.MethodPost, uploadTargetAlt, pr2)
		if err != nil {
			pw2.Close()
			http.Error(w, "upload failed", http.StatusInternalServerError)
			return
		}
		go func() {
			defer pw2.Close()
			defer writer2.Close()
			part, err := writer2.CreateFormFile("file", header.Filename)
			if err != nil {
				pw2.CloseWithError(err)
				return
			}
			if _, err := io.Copy(part, file); err != nil {
				pw2.CloseWithError(err)
				return
			}
		}()
		req2.Header.Set("Content-Type", writer2.FormDataContentType())

		resp2, err := client.Do(req2)
		if err != nil {
			log.Printf("upload proxy error (0x0.st): %v", err)
			http.Error(w, "upload proxy failed", http.StatusBadGateway)
			return
		}
		defer resp2.Body.Close()

		if resp2.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp2.Body, 512))
			log.Printf("0x0.st returned %d: %s", resp2.StatusCode, string(body))
			http.Error(w, "upload rejected by host", resp2.StatusCode)
			return
		}

		urlBytes, err := io.ReadAll(io.LimitReader(resp2.Body, 1024))
		if err != nil {
			http.Error(w, "failed to read upload response", http.StatusInternalServerError)
			return
		}

		url := strings.TrimSpace(string(urlBytes))
		if url == "" || !strings.HasPrefix(url, "https://") {
			http.Error(w, "invalid upload response", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(url))
	}
}
