package daemon

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDaemonExportsOTLPMetrics(t *testing.T) {
	controlURL, _, token := startControl(t, 2)
	dir := t.TempDir()
	node := enrollNode(t, controlURL, token, dir, "metrics-node")

	var mu sync.Mutex
	lastBody := ""
	lastPath := ""
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastBody = string(raw)
		lastPath = r.URL.Path
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	opts := meshOptions(dir)
	opts.OTLPEndpoint = ts.URL
	opts.OTLPInterval = 50 * time.Millisecond
	_, _ = startTestDaemon(t, opts)

	waitFor(t, "OTLP metrics export", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return lastPath == "/v1/metrics" &&
			strings.Contains(lastBody, `"fencepost.connected"`) &&
			strings.Contains(lastBody, `"fencepost.enrolled"`) &&
			strings.Contains(lastBody, node.res.NodeID)
	})
}
