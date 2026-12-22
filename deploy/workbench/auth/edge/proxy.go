package main

import (
	"errors"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

type edge struct {
	cluster http.RoundTripper
	tokens  http.Client
}

func newEdge(cluster, tokens http.RoundTripper) *edge {
	return &edge{
		cluster: cluster,
		tokens:  http.Client{Transport: tokens, CheckRedirect: noRedirect, Timeout: 10 * time.Second},
	}
}

func secure(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' wss://"+publicHost+"; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
}

func fail(w http.ResponseWriter, status int) {
	http.Error(w, http.StatusText(status), status)
}

func validToken(token string, limit int) bool {
	if len(token) == 0 || len(token) > limit {
		return false
	}
	for i := range len(token) {
		c := token[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' ||
			strings.IndexByte("-._~+/", c) >= 0) {
			return false
		}
	}
	return true
}

func browserCookies(h http.Header) (map[string]string, bool) {
	values := make(map[string]string)
	for _, line := range h.Values("Cookie") {
		cookies, err := http.ParseCookie(line)
		if err != nil {
			return nil, false
		}
		for _, c := range cookies {
			switch c.Name {
			case stateCookie, proofCookie, accessCookie:
				if _, exists := values[c.Name]; exists || c.Quoted {
					return nil, false
				}
				values[c.Name] = c.Value
			}
		}
	}
	return values, true
}

func connectionUpgrade(h http.Header) bool {
	for _, line := range h.Values("Connection") {
		for _, field := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(field), "upgrade") {
				return true
			}
		}
	}
	return false
}

func (e *edge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secure(w.Header())
	if r.Host != publicHost || r.URL.IsAbs() || r.URL.Host != "" || r.URL.User != nil ||
		!strings.HasPrefix(r.URL.Path, "/") || strings.HasPrefix(r.URL.Path, "//") ||
		r.Method == http.MethodConnect || r.Method == http.MethodTrace {
		fail(w, http.StatusBadRequest)
		return
	}
	h := r.Header
	origins, auth, marker := h.Values("Origin"), h.Values("Authorization"), h.Values("X-SBX-Request")
	if h.Values("X-SBX-Web") != nil || len(origins) > 1 || len(auth) > 1 || len(marker) > 1 ||
		(len(origins) == 1 && origins[0] != publicOrigin) || (len(marker) == 1 && marker[0] != "1") {
		fail(w, http.StatusForbidden)
		return
	}
	ws := connectionUpgrade(h)
	if ws || len(h.Values("Upgrade")) != 0 {
		if !ws || len(h.Values("Upgrade")) != 1 || !strings.EqualFold(h.Get("Upgrade"), "websocket") ||
			r.Method != http.MethodGet || r.ContentLength != 0 || len(h.Values("Sec-WebSocket-Key")) != 1 ||
			len(h.Values("Sec-WebSocket-Version")) != 1 || h.Get("Sec-WebSocket-Version") != "13" {
			fail(w, http.StatusBadRequest)
			return
		}
	}
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet && !ws {
		w.WriteHeader(http.StatusOK)
		return
	}

	// Construct a new header set instead of editing untrusted forwarding,
	// cookie, Access, hop-by-hop or application identity headers in place.
	out := allow(h, "Accept", "Content-Type", "If-None-Match", "If-Modified-Since", "Last-Event-ID", "X-SBX-Request")
	if ws {
		out.Set("Connection", "Upgrade")
		out.Set("Upgrade", "websocket")
		out.Set("Sec-WebSocket-Key", h.Get("Sec-WebSocket-Key"))
		out.Set("Sec-WebSocket-Version", "13")
	}

	if len(auth) == 1 {
		scheme, token, ok := strings.Cut(auth[0], " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || !validToken(token, 8192) ||
			len(origins) != 0 || len(h.Values("Cookie")) != 0 || len(marker) != 1 || r.URL.Path == callbackPath {
			fail(w, http.StatusForbidden)
			return
		}
		out.Set("Authorization", "Bearer "+token)
	} else {
		safe := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
		if (ws || !safe) && len(origins) != 1 {
			fail(w, http.StatusForbidden)
			return
		}
		cookies, ok := browserCookies(h)
		if !ok {
			fail(w, http.StatusBadRequest)
			return
		}
		if r.URL.Path == callbackPath {
			if r.Method != http.MethodGet || ws {
				fail(w, http.StatusBadRequest)
				return
			}
			e.callback(w, r, cookies)
			return
		}
		token, present := cookies[accessCookie]
		if !present && r.Method == http.MethodGet && r.URL.Path == "/" && !ws {
			beginLogin(w)
			return
		}
		if !validToken(token, maxTokenBytes) {
			fail(w, http.StatusUnauthorized)
			return
		}
		out.Set("Authorization", "Bearer "+token)
		out.Set("X-SBX-Web", "1")
		if len(origins) == 1 {
			out.Set("Origin", clusterOrigin)
		}
	}

	e.forward(w, r, out, ws)
}

func allow(h http.Header, names ...string) http.Header {
	out := make(http.Header)
	for _, name := range names {
		for _, value := range h.Values(name) {
			out.Add(name, value)
		}
	}
	return out
}

// ReverseProxy passes informational responses through before ModifyResponse.
// Discard them so unfiltered upstream headers cannot reach the browser.
type proxyWriter struct{ http.ResponseWriter }

func (w proxyWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w proxyWriter) WriteHeader(status int) {
	if status >= 200 {
		secure(w.Header())
		w.ResponseWriter.WriteHeader(status)
	}
}

func (e *edge) forward(w http.ResponseWriter, r *http.Request, headers http.Header, ws bool) {
	proxy := httputil.ReverseProxy{
		Transport: e.cluster,
		ErrorLog:  quiet,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host = "https", clusterHost
			p.Out.Host = clusterHost
			p.Out.Header = headers
			p.Out.Trailer = nil
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Trailer = nil
			if resp.StatusCode == http.StatusSwitchingProtocols {
				if !ws || !connectionUpgrade(resp.Header) || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
					return errors.New("unexpected upgrade")
				}
				resp.Header = allow(resp.Header, "Sec-WebSocket-Accept")
				resp.Header.Set("Connection", "Upgrade")
				resp.Header.Set("Upgrade", "websocket")
				return nil
			}
			if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified {
				return errors.New("upstream redirect refused")
			}
			resp.Header = allow(resp.Header, "Content-Type", "Content-Length", "Content-Encoding",
				"ETag", "Last-Modified", "Retry-After", "WWW-Authenticate")
			if resp.StatusCode == http.StatusUnauthorized && headers.Get("X-SBX-Web") == "1" {
				http.SetCookie(w, cookie(accessCookie, "", -1))
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			fail(w, http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(proxyWriter{w}, r)
}
