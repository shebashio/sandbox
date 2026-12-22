package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

const apiPath = "/api/v1/kubernetes"

func browser(method string) *http.Request {
	r := request(method, apiPath)
	r.AddCookie(cookie(accessCookie, "web.fixture", 60))
	return r
}

func cli() *http.Request {
	r := request("GET", apiPath)
	r.Header.Set("Authorization", "Bearer cli.fixture")
	r.Header.Set("X-SBX-Request", "1")
	return r
}

const handshakeNonce = "dGhlIHNhbXBsZSBub25jZQ==" // RFC 6455 handshake example

func upgrade(r *http.Request) {
	r.Header.Set("Connection", "keep-alive, Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Key", handshakeNonce)
	r.Header.Set("Sec-WebSocket-Version", "13")
}

func TestGuard(t *testing.T) {
	e := newEdge(unexpected(t), unexpected(t))
	run(t, e, request("GET", "/healthz"), 200)
	wrong := request("GET", "/healthz")
	wrong.Host = "localhost:8080"
	run(t, e, wrong, 400)
	for _, path := range []string{apiPath, "/api/v1/me", "/assets/main.js"} {
		resp := run(t, e, request("GET", path), 401)
		if resp.Header.Get("Location") != "" || len(resp.Cookies()) != 0 {
			t.Fatal("implicit login")
		}
	}
	for _, tc := range []struct {
		name          string
		base          *http.Request
		header, value string
		code          int
	}{
		{"foreign origin", browser("GET"), "Origin", publicOrigin + ".invalid", 403},
		{"port alias", browser("POST"), "Origin", publicOrigin + ":443", 403},
		{"null origin", browser("POST"), "Origin", "null", 403},
		{"duplicate cookie", browser("GET"), "Cookie", accessCookie + "=other", 400},
		{"cookie and bearer", cli(), "Cookie", accessCookie + "=other", 403},
		{"CLI origin", cli(), "Origin", publicOrigin, 403},
		{"CLI duplicate marker", cli(), "X-SBX-Request", "1", 403},
		{"CLI duplicate auth", cli(), "Authorization", "Bearer extra", 403},
		{"CLI spoof", cli(), "X-SBX-Web", "1", 403},
		{"browser spoof", browser("GET"), "X-SBX-Web", "0", 403},
		{"non-websocket", browser("GET"), "Upgrade", "h2c", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.base.Header.Add(tc.header, tc.value)
			run(t, e, tc.base, tc.code)
		})
	}
	missing := cli()
	missing.Header.Del("X-SBX-Request")
	run(t, e, missing, 403)
	for _, value := range []string{"", "Basic invalid", "Bearer ", "Bearer one two", "Bearer one,two"} {
		r := cli()
		r.Header.Set("Authorization", value)
		run(t, e, r, 403)
	}
	duplicate := browser("GET")
	duplicate.Header.Add("Origin", publicOrigin)
	duplicate.Header.Add("Origin", publicOrigin)
	run(t, e, duplicate, 403)
	run(t, e, browser("POST"), 403)
	ws := browser("GET")
	upgrade(ws)
	run(t, e, ws, 403)
}

func TestProxyAllowlist(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		req                            *http.Request
		wantToken, web, origin, marker string
	}{
		{"cli", cli(), "cli.fixture", "", "", "1"},
		{"safe", browser("GET"), "web.fixture", "1", "", ""},
		{"unsafe", browser("POST"), "web.fixture", "1", clusterOrigin, "1"},
		{"no invented request marker", browser("POST"), "web.fixture", "1", clusterOrigin, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.req
			if tc.origin != "" {
				r.Header.Set("Origin", publicOrigin)
			}
			if tc.marker != "" {
				r.Header.Set("X-SBX-Request", tc.marker)
			}
			for _, h := range []string{"CF-Access-Token", "CF-Access-Jwt-Assertion", "CF-Connecting-IP",
				"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded",
				"X-Original-URL", "X-SBX-Identity", "Proxy-Authorization", "X-Other", "Referer"} {
				r.Header.Set(h, "discard")
			}
			r.Header.Set("Connection", "X-SBX-Web, Authorization")
			r.Header.Set("Content-Type", "application/json")
			r.Trailer = http.Header{"X-Sbx-Web": {"spoof"}}
			calls := 0
			cluster := roundTrip(func(out *http.Request) (*http.Response, error) {
				calls++
				if out.URL.String() != clusterOrigin+apiPath || out.Host != clusterHost || len(out.Trailer) != 0 ||
					out.Header.Get("Authorization") != "Bearer "+tc.wantToken ||
					out.Header.Get("X-SBX-Web") != tc.web || out.Header.Get("X-SBX-Request") != tc.marker ||
					out.Header.Get("Origin") != tc.origin || out.Header.Get("Content-Type") != "application/json" {
					t.Fatal("incorrect cluster request")
				}
				for name, values := range out.Header {
					switch name {
					case "X-Sbx-Web", "X-Sbx-Request", "Origin", "Authorization", "Content-Type", "User-Agent":
					default:
						t.Fatalf("unexpected header name %s", name)
					}
					if len(values) != 1 {
						t.Fatal("duplicated header")
					}
				}
				res := respond(200, "ok")
				res.Header.Set("Content-Type", "text/plain")
				res.Header.Set("Set-Cookie", "other=discard")
				res.Header.Set("Location", "https://other.invalid/")
				res.Header.Set("Access-Control-Allow-Origin", "*")
				res.Header.Set("CF-Test", "private")
				res.Trailer = http.Header{"X-Other": {"discard"}}
				return res, nil
			})
			resp := run(t, newEdge(cluster, unexpected(t)), r, 200)
			body, err := io.ReadAll(resp.Body)
			if calls != 1 || err != nil || string(body) != "ok" ||
				resp.Header.Get("Content-Type") != "text/plain" || len(resp.Cookies()) != 0 ||
				resp.Header.Get("Location") != "" || resp.Header.Get("CF-Test") != "" ||
				resp.Header.Get("Access-Control-Allow-Origin") != "" || len(resp.Trailer) != 0 {
				t.Fatal("incorrect proxy response")
			}
		})
	}
}

func TestClusterFailure(t *testing.T) {
	e := newEdge(roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/" {
			return respond(401, ""), nil
		}
		resp := respond(302, "private")
		resp.Header.Set("Location", "https://foreign.invalid")
		return resp, nil
	}), unexpected(t))
	bad := run(t, e, cli(), 502)
	body, _ := io.ReadAll(bad.Body)
	if bad.Header.Get("Location") != "" || strings.Contains(string(body), "private") {
		t.Fatal("leaked cluster redirect")
	}
	r := browser("GET")
	r.URL.Path = "/"
	expired := checkCookies(t, run(t, e, r, 401))
	if len(expired) != 1 || expired[accessCookie].MaxAge != -1 {
		t.Fatal("expired browser credential retained")
	}
}
