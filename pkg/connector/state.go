package connector

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/radryc/fencepost/pkg/client"
	"github.com/radryc/fencepost/pkg/keys"
)

// StateStore persists the connector's keys and enrollment config. PVC-backed
// deployments use FileStateStore; Kubernetes Secret deployments use
// K8sSecretStore.
type StateStore interface {
	Load(ctx context.Context) ([]byte, error)
	Save(ctx context.Context, data []byte) error
}

// PersistedState is the connector's durable identity and enrollment metadata.
type PersistedState struct {
	Keys   keys.Material `json:"keys"`
	Config client.Config `json:"config"`
}

// FileStateStore stores connector state in a file (PVC/emptyDir/host mount).
type FileStateStore struct {
	Path string
}

// Load reads the state file, returning (nil, nil) when it does not exist.
func (s FileStateStore) Load(_ context.Context) ([]byte, error) {
	raw, err := os.ReadFile(s.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return raw, nil
}

// Save writes the state file atomically with 0600 permissions.
func (s FileStateStore) Save(_ context.Context, data []byte) error {
	return keys.WriteFileAtomic(s.Path, data, 0o600)
}

// K8sSecretStore persists state in a single namespace-scoped Kubernetes Secret
// via the in-cluster API using the pod's service-account token.
type K8sSecretStore struct {
	BaseURL   string
	Namespace string
	Name      string
	DataKey   string
	Token     string
	HTTP      *http.Client
}

// DefaultSecretDataKey is the state document key inside the Secret.
const DefaultSecretDataKey = "state.json"

// Load fetches and decodes the Secret state document.
func (s *K8sSecretStore) Load(ctx context.Context) ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	req, err := s.request(ctx, http.MethodGet, s.secretURL(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("connector: read Kubernetes secret %s/%s: %w", s.Namespace, s.Name, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("connector: Kubernetes API GET secret returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var doc struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("connector: decode Kubernetes secret: %w", err)
	}
	encoded := strings.TrimSpace(doc.Data[s.dataKey()])
	if encoded == "" {
		return nil, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("connector: decode Kubernetes secret %s: %w", s.dataKey(), err)
	}
	return decoded, nil
}

// Save creates or updates the Secret with the encoded state document.
func (s *K8sSecretStore) Save(ctx context.Context, data []byte) error {
	if err := s.validate(); err != nil {
		return err
	}
	// Probe existence first so we know whether to POST or PUT.
	getReq, err := s.request(ctx, http.MethodGet, s.secretURL(), nil)
	if err != nil {
		return err
	}
	resp, err := s.httpClient().Do(getReq)
	if err != nil {
		return fmt.Errorf("connector: probe Kubernetes secret %s/%s: %w", s.Namespace, s.Name, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	exists := resp.StatusCode == http.StatusOK
	method := http.MethodPost
	endpoint := strings.TrimRight(s.BaseURL, "/") + "/api/v1/namespaces/" + url.PathEscape(s.Namespace) + "/secrets"
	if exists {
		method = http.MethodPut
		endpoint = s.secretURL()
	}
	payload := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name":      s.Name,
			"namespace": s.Namespace,
			"labels":    map[string]string{"app.kubernetes.io/managed-by": "fencepost-connector"},
		},
		"type": "Opaque",
		"data": map[string]string{s.dataKey(): base64.StdEncoding.EncodeToString(data)},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := s.request(ctx, method, endpoint, raw)
	if err != nil {
		return err
	}
	resp, err = s.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("connector: write Kubernetes secret %s/%s: %w", s.Namespace, s.Name, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("connector: Kubernetes API %s secret returned HTTP %d: %s", method, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (s *K8sSecretStore) validate() error {
	if strings.TrimSpace(s.Name) == "" || strings.TrimSpace(s.Namespace) == "" {
		return errors.New("connector: Kubernetes secret name and namespace are required")
	}
	if strings.TrimSpace(s.BaseURL) == "" {
		s.BaseURL = "https://kubernetes.default.svc"
	}
	return nil
}

func (s *K8sSecretStore) dataKey() string {
	if strings.TrimSpace(s.DataKey) == "" {
		return DefaultSecretDataKey
	}
	return s.DataKey
}

func (s *K8sSecretStore) secretURL() string {
	return strings.TrimRight(s.BaseURL, "/") + "/api/v1/namespaces/" + url.PathEscape(s.Namespace) + "/secrets/" + url.PathEscape(s.Name)
}

func (s *K8sSecretStore) request(ctx context.Context, method, endpoint string, body []byte) (*http.Request, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
	}
	return req, nil
}

func (s *K8sSecretStore) httpClient() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	s.HTTP = &http.Client{Timeout: 15 * time.Second}
	return s.HTTP
}

// NewInClusterSecretStore builds a K8sSecretStore from the standard pod
// service-account token, namespace, and CA certificate files. name may be
// empty to return nil.
func NewInClusterSecretStore(name, dataKey string) (*K8sSecretStore, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, nil
	}
	const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"
	tokenRaw, err := os.ReadFile(filepath.Join(saDir, "token"))
	if err != nil {
		return nil, fmt.Errorf("connector: read service-account token: %w", err)
	}
	nsRaw, err := os.ReadFile(filepath.Join(saDir, "namespace"))
	if err != nil {
		ns := strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
		if ns == "" {
			return nil, fmt.Errorf("connector: read service-account namespace: %w", err)
		}
		nsRaw = []byte(ns)
	}
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if caRaw, err := os.ReadFile(filepath.Join(saDir, "ca.crt")); err == nil {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(caRaw) {
			transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
	}
	base := strings.TrimSpace(os.Getenv("FENCEPOST_KUBERNETES_API"))
	if base == "" {
		base = "https://kubernetes.default.svc"
	}
	return &K8sSecretStore{
		BaseURL:   base,
		Namespace: strings.TrimSpace(string(nsRaw)),
		Name:      name,
		DataKey:   dataKey,
		Token:     strings.TrimSpace(string(tokenRaw)),
		HTTP:      &http.Client{Timeout: 15 * time.Second, Transport: transport},
	}, nil
}

// DecodeState decodes a persisted connector state document.
func DecodeState(raw []byte) (*PersistedState, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var st PersistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("connector: decode persisted state: %w", err)
	}
	return &st, nil
}

// EncodeState encodes connector state for persistence.
func EncodeState(st *PersistedState) ([]byte, error) {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
