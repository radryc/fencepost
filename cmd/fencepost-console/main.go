// Command fencepost-console serves the Fencepost web console and reverse
// proxies the control-plane API on the same origin so the SPA needs no CORS
// configuration or separate API URL. When OIDC environment settings are
// present it also runs the browser Authorization Code + PKCE login flow and
// injects the resulting ID token into proxied API calls.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/version"
	"github.com/radryc/fencepost/web"
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	listen := flag.String("listen", envOr("FENCEPOST_LISTEN", ":8080"), "HTTP listen address")
	controlURL := flag.String("control-url", envOr("FENCEPOST_CONTROL_URL", "http://fencepost-control.strata.svc.cluster.local:8080"), "fencepost-control base URL to proxy /v1 requests to")
	domain := flag.String("domain", envOr("FENCEPOST_DOMAIN", "fp.internal"), "MeshDNS domain shown in the console config")
	flag.Parse()

	target, err := url.Parse(strings.TrimRight(strings.TrimSpace(*controlURL), "/"))
	if err != nil || target.Scheme == "" || target.Host == "" {
		log.Fatalf("invalid --control-url %q", *controlURL)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ErrorHandler = func(rw http.ResponseWriter, r *http.Request, err error) {
		log.Printf("proxy %s %s: %v", r.Method, r.URL.Path, err)
		writeJSON(rw, http.StatusBadGateway, map[string]any{
			"error":   "control_unavailable",
			"message": "fencepost-control is unavailable",
		})
	}

	oidcClient, err := newOIDCClient(context.Background())
	if err != nil {
		log.Fatalf("configure OIDC: %v", err)
	}
	if oidcClient != nil {
		log.Printf("console SSO enabled (issuer=%s client=%s provider=%s)", oidcClient.issuer, oidcClient.cfg.ClientID, oidcClient.providerName)
	}

	assets, err := fs.Sub(web.Files, ".")
	if err != nil {
		log.Fatalf("embedded console assets: %v", err)
	}
	static := http.FileServer(http.FS(assets))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(rw http.ResponseWriter, _ *http.Request) {
		writeJSON(rw, http.StatusOK, map[string]any{
			"status":  "ok",
			"version": version.Version,
		})
	})
	mux.HandleFunc("GET /config.json", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Cache-Control", "no-store")
		authMode := "invite"
		var oidcCfg map[string]any
		if oidcClient != nil {
			authMode = "oidc"
			oidcCfg = map[string]any{
				"loginUrl":     "/auth/login",
				"logoutUrl":    "/auth/logout",
				"sessionUrl":   "/auth/session",
				"providerName": oidcClient.providerName,
			}
		}
		resp := map[string]any{
			"apiUrl":   "",
			"authMode": authMode,
			"domain":   strings.TrimSpace(*domain),
			"stunServers": []string{
				"stun.cloudflare.com:3478",
				"stun.l.google.com:19302",
			},
		}
		if oidcCfg != nil {
			resp["oidc"] = oidcCfg
		}
		writeJSON(rw, http.StatusOK, resp)
	})
	if oidcClient != nil {
		mux.HandleFunc("GET /auth/login", oidcClient.loginHandler)
		mux.HandleFunc("GET /auth/callback", oidcClient.callbackHandler)
		mux.HandleFunc("GET /auth/session", oidcClient.sessionHandler)
		mux.HandleFunc("GET /auth/logout", oidcClient.logoutHandler)
	}
	apiProxy := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if token := sessionToken(r); token != "" && strings.TrimSpace(r.Header.Get("Authorization")) == "" {
			clone := r.Clone(r.Context())
			clone.Header = r.Header.Clone()
			clone.Header.Set("Authorization", "Bearer "+token)
			r = clone
		}
		proxy.ServeHTTP(rw, r)
	})
	mux.Handle("/v1/", apiProxy)
	mux.Handle("/.well-known/fencepost", apiProxy)
	mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		clean := path.Clean("/" + r.URL.Path)
		if clean == "/" {
			clean = "/index.html"
		}
		name := strings.TrimPrefix(clean, "/")
		if f, err := assets.Open(name); err == nil {
			info, statErr := f.Stat()
			_ = f.Close()
			if statErr == nil && !info.IsDir() {
				static.ServeHTTP(rw, r)
				return
			}
		}
		// SPA routes such as /login?code=... fall back to index.html without
		// redirecting away from the requested path or its query string.
		f, err := assets.Open("index.html")
		if err != nil {
			http.NotFound(rw, r)
			return
		}
		defer f.Close()
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.Header().Set("Cache-Control", "no-store")
		_, _ = io.Copy(rw, f)
	})

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("fencepost-console listening on %s (control=%s version=%s)", *listen, target, version.Version)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}
