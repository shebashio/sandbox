package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	authHost      = "auth.example.org"
	issuer        = "https://" + authHost
	authorizeURL  = issuer + "/api/oidc/authorization"
	tokenURL      = "http://sbx-auth-origin:9091/api/oidc/token"
	callbackPath  = "/oauth/callback"
	redirectURI   = publicOrigin + callbackPath
	clientID      = "sbx-web"
	audience      = "urn:sbx:workbench"
	scope         = "sbx:manage"
	stateCookie   = "__Host-sbx-state"
	proofCookie   = "__Host-sbx-verifier"
	accessCookie  = "__Host-sbx-access"
	maxAge        = 300
	maxTokenBytes = 3800 // leave room for cookie name and attributes
)

func cookie(name, value string, seconds int) *http.Cookie {
	return &http.Cookie{
		Name: name, Value: value, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: seconds,
		Expires: time.Now().Add(time.Duration(seconds) * time.Second),
	}
}

func randomValue() (string, error) {
	var b [32]byte
	_, err := rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:]), err
}

func beginLogin(w http.ResponseWriter) {
	state, err := randomValue()
	if err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	verifier, err := randomValue()
	if err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	digest := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI},
		"scope": {scope}, "audience": {audience}, "state": {state},
		"code_challenge_method": {"S256"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(digest[:])},
	}
	http.SetCookie(w, cookie(stateCookie, state, maxAge))
	http.SetCookie(w, cookie(proofCookie, verifier, maxAge))
	w.Header().Set("Location", authorizeURL+"?"+q.Encode())
	w.WriteHeader(http.StatusFound)
}

func validRandom(value string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return len(value) == 43 && err == nil && len(b) == 32
}

func (e *edge) callback(w http.ResponseWriter, r *http.Request, cookies map[string]string) {
	// Consume both cookies on success and on every failed callback. Never
	// reflect the authorization code, provider errors or a return URL.
	http.SetCookie(w, cookie(stateCookie, "", -1))
	http.SetCookie(w, cookie(proofCookie, "", -1))
	q, err := url.ParseQuery(r.URL.RawQuery)
	state, verifier := cookies[stateCookie], cookies[proofCookie]
	code := q.Get("code")
	if err != nil || q.Has("error") || len(q["state"]) != 1 || len(q["code"]) != 1 ||
		code == "" || len(code) > 4096 || !validRandom(state) || !validRandom(verifier) ||
		subtle.ConstantTimeCompare([]byte(state), []byte(q.Get("state"))) != 1 ||
		(q.Has("iss") && (len(q["iss"]) != 1 || q.Get("iss") != issuer)) {
		fail(w, http.StatusBadRequest)
		return
	}
	token := e.exchange(r, code, verifier)
	if token == nil {
		fail(w, http.StatusBadGateway)
		return
	}
	http.SetCookie(w, token)
	w.Header().Set("Location", "/")
	w.WriteHeader(http.StatusSeeOther)
}

func (e *edge) exchange(r *http.Request, code, verifier string) *http.Cookie {
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
		"code_verifier": {verifier}, "redirect_uri": {redirectURI},
		"scope": {scope}, "audience": {audience},
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil
	}
	req.Host = authHost
	req.Header.Set("X-Forwarded-Host", authHost)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := e.tokens.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	const limit = 32 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var result struct {
		Token    string          `json:"access_token"`
		Type     string          `json:"token_type"`
		Lifetime int             `json:"expires_in"`
		Scope    *string         `json:"scope"`
		Error    json.RawMessage `json:"error"`
	}
	// SBX verifies the signature, client ID, subject, scope, audience and
	// lifetime. The edge only accepts a bounded, cookie-safe bearer value.
	if err != nil || len(body) > limit || json.Unmarshal(body, &result) != nil ||
		result.Error != nil || !strings.EqualFold(result.Type, "Bearer") ||
		result.Lifetime <= 0 || !validToken(result.Token, maxTokenBytes) ||
		(result.Scope != nil && *result.Scope != scope) {
		return nil
	}
	return cookie(accessCookie, result.Token, min(result.Lifetime, maxAge))
}
