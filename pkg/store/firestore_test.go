package store

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/radryc/fencepost/pkg/api"
)

type fakeFirestore struct {
	mu        sync.Mutex
	raw       string
	update    string
	exists    bool
	commits   int
	conflicts int
}

func newFakeFirestore(t *testing.T) (*fakeFirestore, *httptest.Server) {
	t.Helper()
	f := &fakeFirestore{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/documents/fencepost/state"):
			f.mu.Lock()
			defer f.mu.Unlock()
			if !f.exists {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":       "projects/test/databases/(default)/documents/fencepost/state",
				"updateTime": f.update,
				"fields": map[string]any{
					"json": map[string]any{"stringValue": f.raw},
				},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/documents:commit"):
			var body struct {
				Writes []struct {
					Update struct {
						Name   string `json:"name"`
						Fields map[string]struct {
							StringValue string `json:"stringValue"`
						} `json:"fields"`
					} `json:"update"`
					CurrentDocument struct {
						Exists     *bool  `json:"exists"`
						UpdateTime string `json:"updateTime"`
					} `json:"currentDocument"`
				} `json:"writes"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Writes) != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			write := body.Writes[0]
			stale := false
			if write.CurrentDocument.Exists != nil && !*write.CurrentDocument.Exists {
				stale = f.exists
			} else if f.exists && write.CurrentDocument.UpdateTime != f.update {
				stale = true
			} else if !f.exists && write.CurrentDocument.UpdateTime != "" {
				stale = true
			}
			if stale {
				f.conflicts++
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":{"status":"ABORTED","message":"concurrent modification"}}`))
				return
			}
			next := write.Update.Fields["json"].StringValue
			f.raw = next
			f.exists = true
			f.commits++
			f.update = time.Unix(0, int64(f.commits)+1).UTC().Format(time.RFC3339Nano)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return f, ts
}

func TestFirestorePersistsAcrossInstances(t *testing.T) {
	_, ts := newFakeFirestore(t)
	ctx := context.Background()
	open := func() *Firestore {
		st, err := OpenFirestore(FirestoreOptions{ProjectID: "test", BaseURL: ts.URL, HTTPClient: ts.Client()})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	st1 := open()
	mustTenant(t, st1, "acme", 2)
	st2 := open()
	got, err := st2.GetTenant(ctx, "acme")
	if err != nil || got.ID != "acme" || got.MaxEndpoints != 2 {
		t.Fatalf("second instance tenant = %+v, %v", got, err)
	}
	if _, err := st2.UpdateTenant(ctx, "acme", func(tenant *api.Tenant) error {
		tenant.MaxEndpoints = 7
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err = st1.GetTenant(ctx, "acme")
	if err != nil || got.MaxEndpoints != 7 {
		t.Fatalf("first instance after update = %+v, %v", got, err)
	}
}

func TestFirestoreMissingProjectRejected(t *testing.T) {
	if _, err := OpenFirestore(FirestoreOptions{}); err == nil {
		t.Fatal("expected project ID validation error")
	}
}
