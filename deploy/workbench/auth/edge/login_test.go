package main

import (
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func unexpected(t *testing.T) roundTrip {
	t.Helper()
	return func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected upstream request")
		return nil, nil
	}
}

func request(method, path string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.Host = publicHost
	return r
}

func respond(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header),
	}
}

func run(t *testing.T, handler http.Handler, r *http.Request, status int) *http.Response {
	t.Helper()
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	resp := w.Result()
	t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != status {
		t.Fatalf("got status %d, want %d", resp.StatusCode, status)
	}
	for _, name := range []string{"Strict-Transport-Security", "Content-Security-Policy",
		"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if resp.Header.Get(name) == "" {
			t.Errorf("missing %s", name)
		}
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("response is cacheable")
	}
	return resp
}

func checkCookies(t *testing.T, resp *http.Response) map[string]*http.Cookie {
	t.Helper()
	cookies := make(map[string]*http.Cookie)
	for _, c := range resp.Cookies() {
		if !strings.HasPrefix(c.Name, "__Host-") || !c.HttpOnly || !c.Secure || c.Path != "/" ||
			c.Domain != "" || c.SameSite != http.SameSiteLaxMode || c.MaxAge > 300 || c.MaxAge == 0 ||
			c.Expires.IsZero() || cookies[c.Name] != nil {
			t.Fatal("invalid cookie attributes or duplicate cookie")
		}
		cookies[c.Name] = c
	}
	return cookies
}

func TestBrowserLoginPKCE(t *testing.T) {
	var verifier string
	calls := 0
	tokens := roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != "http://sbx-auth-origin:9091/api/oidc/token" ||
			r.Host != "auth.example.org" || r.Header.Get("X-Forwarded-Host") != "auth.example.org" ||
			r.Header.Get("X-Forwarded-Proto") != "https" || r.Header.Get("Cookie") != "" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("CF-Access-Token") != "" {
			t.Fatal("unexpected token endpoint, authority or forwarded credentials")
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal("invalid exchange form")
		}
		want := url.Values{
			"client_id": {"sbx-web"}, "grant_type": {"authorization_code"}, "code": {"one+use/code"},
			"code_verifier": {verifier}, "redirect_uri": {"https://sbx.example.org/oauth/callback"},
			"audience": {"urn:sbx:workbench"}, "scope": {"sbx:manage"},
		}
		if !reflect.DeepEqual(r.PostForm, want) {
			t.Fatal("incorrect public client exchange")
		}
		return respond(200, `{"token_type":"Bearer","access_token":"fixture.only.token","expires_in":900,"scope":"sbx:manage","refresh_token":"discard"}`), nil
	})
	e := newEdge(unexpected(t), tokens)
	start := run(t, e, request("GET", "/?next=https://untrusted.invalid"), 302)
	cookies := checkCookies(t, start)
	if len(cookies) != 2 || cookies[stateCookie] == nil || cookies[proofCookie] == nil {
		t.Fatal("missing challenge cookies")
	}
	state := cookies[stateCookie].Value
	verifier = cookies[proofCookie].Value
	if state == verifier || !validRandom(state) || !validRandom(verifier) {
		t.Fatal("invalid state or verifier")
	}
	digest := sha256.Sum256([]byte(verifier))
	want := url.Values{
		"response_type": {"code"}, "client_id": {"sbx-web"}, "state": {state},
		"code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])},
		"redirect_uri": {"https://sbx.example.org/oauth/callback"}, "scope": {"sbx:manage"},
		"audience": {"urn:sbx:workbench"},
	}
	if start.Header.Get("Location") != "https://auth.example.org/api/oidc/authorization?"+want.Encode() {
		t.Fatal("unexpected authorization request")
	}
	again := checkCookies(t, run(t, e, request("GET", "/"), 302))
	if again[stateCookie].Value == state || again[proofCookie].Value == verifier {
		t.Fatal("challenge reused")
	}
	callback := request("GET", callbackPath+"?state="+state+"&code=one%2Buse%2Fcode&next=https://untrusted.invalid")
	callback.Header.Set("Cf-Access-Token", "discard")
	callback.Header.Set("X-Forwarded-Host", "untrusted.invalid")
	for _, c := range cookies {
		callback.AddCookie(c)
	}
	done := run(t, e, callback, 303)
	final := checkCookies(t, done)
	if calls != 1 || done.Header.Get("Location") != "/" || len(final) != 3 ||
		final[stateCookie].MaxAge != -1 || final[proofCookie].MaxAge != -1 ||
		final[accessCookie].Value != "fixture.only.token" || final[accessCookie].MaxAge != 300 {
		t.Fatal("login did not clear challenges, cap the access token or fix the return path")
	}
}

func TestBadCallbacksNeverExchange(t *testing.T) {
	e := newEdge(unexpected(t), unexpected(t))
	c := checkCookies(t, run(t, e, request("GET", "/"), 302))
	state := c[stateCookie].Value
	for _, q := range []string{
		"code=a", "state=" + state, "state=wrong&code=a", "state=" + state + "&code=a&code=b",
		"state=" + state + "&state=" + state + "&code=a", "state=" + state + "&code=a&error=denied",
		"state=" + state + "&code=a&iss=https://other.invalid",
	} {
		r := request("GET", callbackPath+"?"+q)
		r.AddCookie(c[stateCookie])
		r.AddCookie(c[proofCookie])
		cleared := checkCookies(t, run(t, e, r, 400))
		if len(cleared) != 2 || cleared[stateCookie].MaxAge >= 0 || cleared[proofCookie].MaxAge >= 0 {
			t.Fatal("failed callback retained challenge cookies")
		}
	}
	for _, proof := range []string{"", "bad"} {
		r := request("GET", callbackPath+"?code=a&state="+state)
		r.AddCookie(c[stateCookie])
		if proof != "" {
			r.AddCookie(cookie(proofCookie, proof, 60))
		}
		run(t, e, r, 400)
	}
}

func TestTokenResponses(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		ok     bool
	}{
		{307, "private", false},
		{401, "private", false},
		{200, `{"token_type":"Bearer","access_token":"private","expires_in":0}`, false},
		{200, `{"token_type":"Bearer","access_token":"private","expires_in":60,"scope":"read"}`, false},
		{200, `{"token_type":"other","access_token":"private","expires_in":60}`, false},
		{200, `{"token_type":"Bearer","access_token":"private;bad","expires_in":60}`, false},
		{200, strings.Repeat(" ", 32769), false},
		{200, `{"token_type":"bearer","access_token":"private","expires_in":42}`, true},
	} {
		calls := 0
		e := newEdge(unexpected(t), roundTrip(func(*http.Request) (*http.Response, error) {
			calls++
			resp := respond(tc.status, tc.body)
			resp.Header.Set("Location", "https://other.invalid/")
			return resp, nil
		}))
		token := e.exchange(request("GET", callbackPath), "fixture", "test")
		if calls != 1 || (token != nil) != tc.ok || (token != nil && token.MaxAge != 42) {
			t.Fatal("token endpoint redirected, invalid response accepted or TTL lost")
		}
	}
}
