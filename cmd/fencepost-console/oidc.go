package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookieName  = "fencepost_session"
	stateCookieName    = "fencepost_oauth_state"
	verifierCookieName = "fencepost_oauth_verifier"
	nextCookieName     = "fencepost_oauth_next"
	sessionMaxAge      = 12 * 3600
	oauthCookieMaxAge  = 10 * 60
)

type oidcClient struct {
	cfg           oauth2.Config
	verifier      *oidc.IDTokenVerifier
	issuer        string
	audience      string
	endSessionURL string
	providerName  string
	secure        bool
}

func envString(key string) string {
	return strings.TrimSpace(os.Getenv(key))
}

func splitScopes(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' || r == ',' })
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return []string{"openid", "email", "profile"}
	}
	return out
}

func newOIDCClient(ctx context.Context) (*oidcClient, error) {
	issuer := envString("FENCEPOST_OIDC_ISSUER")
	if issuer == "" {
		return nil, nil
	}
	clientID := envString("FENCEPOST_OIDC_CLIENT_ID")
	redirectURL := envString("FENCEPOST_OIDC_REDIRECT_URL")
	if clientID == "" || redirectURL == "" {
		return nil, errors.New("FENCEPOST_OIDC_CLIENT_ID and FENCEPOST_OIDC_REDIRECT_URL are required with FENCEPOST_OIDC_ISSUER")
	}
	audience := envString("FENCEPOST_OIDC_AUDIENCE")
	if audience == "" {
		audience = clientID
	}

	discoveryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	provider, err := oidc.NewProvider(discoveryCtx, issuer)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery for %s: %w", issuer, err)
	}
	endpoint := provider.Endpoint()
	authURL := envString("FENCEPOST_OIDC_AUTH_URL")
	if authURL == "" {
		authURL = endpoint.AuthURL
	}
	tokenURL := envString("FENCEPOST_OIDC_TOKEN_URL")
	if tokenURL == "" {
		tokenURL = endpoint.TokenURL
	}
	scopes := splitScopes(envString("FENCEPOST_OIDC_SCOPES"))
	providerName := envString("FENCEPOST_OIDC_PROVIDER_NAME")
	if providerName == "" {
		providerName = "SSO"
	}
	return &oidcClient{
		cfg: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: envString("FENCEPOST_OIDC_CLIENT_SECRET"),
			RedirectURL:  redirectURL,
			Scopes:       scopes,
			Endpoint: oauth2.Endpoint{
				AuthURL:  authURL,
				TokenURL: tokenURL,
			},
		},
		verifier:      provider.Verifier(&oidc.Config{ClientID: audience}),
		issuer:        issuer,
		audience:      audience,
		endSessionURL: envString("FENCEPOST_OIDC_END_SESSION_URL"),
		providerName:  providerName,
		secure:        strings.HasPrefix(strings.ToLower(redirectURL), "https://"),
	}, nil
}

func randomURLSafe(bytesLen int) (string, error) {
	buf := make([]byte, bytesLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func safeNextPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\\\r\n") {
		return "/"
	}
	return raw
}

func (c *oidcClient) setCookie(rw http.ResponseWriter, name, value, path string, maxAge int, httpOnly bool) {
	http.SetCookie(rw, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		HttpOnly: httpOnly,
		Secure:   c.secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (c *oidcClient) clearCookie(rw http.ResponseWriter, name, path string) {
	c.setCookie(rw, name, "", path, -1, true)
}

func (c *oidcClient) loginHandler(rw http.ResponseWriter, r *http.Request) {
	state, err := randomURLSafe(32)
	if err != nil {
		http.Error(rw, "could not start login", http.StatusInternalServerError)
		return
	}
	verifier, err := randomURLSafe(48)
	if err != nil {
		http.Error(rw, "could not start login", http.StatusInternalServerError)
		return
	}
	next := safeNextPath(r.URL.Query().Get("next"))
	c.setCookie(rw, stateCookieName, state, "/auth", oauthCookieMaxAge, true)
	c.setCookie(rw, verifierCookieName, verifier, "/auth", oauthCookieMaxAge, true)
	if next != "/" {
		c.setCookie(rw, nextCookieName, next, "/auth", oauthCookieMaxAge, true)
	} else {
		c.clearCookie(rw, nextCookieName, "/auth")
	}
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])
	authURL := c.cfg.AuthCodeURL(state,
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	http.Redirect(rw, r, authURL, http.StatusFound)
}

func (c *oidcClient) callbackHandler(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := strings.TrimSpace(q.Get("error")); e != "" {
		desc := strings.TrimSpace(q.Get("error_description"))
		if desc != "" {
			e += ": " + desc
		}
		http.Error(rw, "SSO login failed: "+e, http.StatusUnauthorized)
		return
	}
	state := strings.TrimSpace(q.Get("state"))
	code := strings.TrimSpace(q.Get("code"))
	if state == "" || code == "" {
		http.Error(rw, "missing state or code", http.StatusBadRequest)
		return
	}
	stateCookie, err := r.Cookie(stateCookieName)
	if err != nil || stateCookie.Value != state {
		http.Error(rw, "login state mismatch; please try again", http.StatusBadRequest)
		return
	}
	verifierCookie, err := r.Cookie(verifierCookieName)
	if err != nil || strings.TrimSpace(verifierCookie.Value) == "" {
		http.Error(rw, "missing PKCE verifier; please try again", http.StatusBadRequest)
		return
	}
	next := "/"
	if nextCookie, err := r.Cookie(nextCookieName); err == nil {
		next = safeNextPath(nextCookie.Value)
	}
	c.clearCookie(rw, stateCookieName, "/auth")
	c.clearCookie(rw, verifierCookieName, "/auth")
	c.clearCookie(rw, nextCookieName, "/auth")

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	tok, err := c.cfg.Exchange(ctx, code, oauth2.VerifierOption(verifierCookie.Value))
	if err != nil {
		log.Printf("oidc token exchange failed: %v", err)
		http.Error(rw, "SSO token exchange failed", http.StatusUnauthorized)
		return
	}
	rawIDToken, _ := tok.Extra("id_token").(string)
	rawIDToken = strings.TrimSpace(rawIDToken)
	if rawIDToken == "" {
		http.Error(rw, "SSO provider did not return an ID token", http.StatusUnauthorized)
		return
	}
	if _, err := c.verifier.Verify(ctx, rawIDToken); err != nil {
		log.Printf("oidc ID token verification failed: %v", err)
		http.Error(rw, "SSO ID token verification failed", http.StatusUnauthorized)
		return
	}
	c.setCookie(rw, sessionCookieName, rawIDToken, "/", sessionMaxAge, true)
	http.Redirect(rw, r, next, http.StatusFound)
}

func (c *oidcClient) sessionHandler(rw http.ResponseWriter, r *http.Request) {
	claims, ok := sessionClaims(r)
	if !ok {
		writeJSON(rw, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "not signed in"})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"authenticated":      true,
		"subject":            claims.Subject,
		"email":              claims.Email,
		"preferred_username": claims.PreferredUsername,
		"name":               claims.Name,
		"provider":           c.providerName,
	})
}

func (c *oidcClient) logoutHandler(rw http.ResponseWriter, r *http.Request) {
	token := ""
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		token = strings.TrimSpace(cookie.Value)
	}
	c.clearCookie(rw, sessionCookieName, "/")
	if c.endSessionURL != "" && token != "" {
		if u, err := url.Parse(c.endSessionURL); err == nil {
			q := u.Query()
			q.Set("id_token_hint", token)
			if redirect, err := url.Parse(c.cfg.RedirectURL); err == nil && redirect.Scheme != "" && redirect.Host != "" {
				q.Set("post_logout_redirect_uri", redirect.Scheme+"://"+redirect.Host+"/")
			}
			u.RawQuery = q.Encode()
			http.Redirect(rw, r, u.String(), http.StatusFound)
			return
		}
	}
	http.Redirect(rw, r, "/", http.StatusFound)
}

type idTokenClaims struct {
	Subject           string `json:"sub"`
	Email             string `json:"email"`
	PreferredUsername string `json:"preferred_username"`
	Name              string `json:"name"`
	Exp               int64  `json:"exp"`
}

func decodeIDTokenClaims(raw string) (idTokenClaims, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) < 2 {
		return idTokenClaims{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return idTokenClaims{}, false
	}
	var claims idTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return idTokenClaims{}, false
	}
	if claims.Exp != 0 && time.Now().Unix() >= claims.Exp {
		return idTokenClaims{}, false
	}
	return claims, true
}

func sessionClaims(r *http.Request) (idTokenClaims, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return idTokenClaims{}, false
	}
	return decodeIDTokenClaims(strings.TrimSpace(cookie.Value))
}

func sessionToken(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return ""
	}
	raw := strings.TrimSpace(cookie.Value)
	if _, ok := decodeIDTokenClaims(raw); !ok {
		return ""
	}
	return raw
}

func writeJSON(rw http.ResponseWriter, status int, value any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(value)
}
