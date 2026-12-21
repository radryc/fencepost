package client

import (
	"context"
	"fmt"
	"net/url"

	"github.com/radryc/fencepost/pkg/transparency"
)

// TransparencyKey fetches the control plane's key-transparency log public key.
func (c *Client) TransparencyKey(ctx context.Context) (*transparency.KeyResponse, error) {
	var out transparency.KeyResponse
	if _, _, err := c.do(ctx, "GET", "/v1/transparency/key", "", nil, false, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// TransparencyLog fetches signed append-only node-key log entries since the
// given index.
func (c *Client) TransparencyLog(ctx context.Context, since uint64) (*transparency.LogResponse, error) {
	query := ""
	if since > 0 {
		query = "since=" + url.QueryEscape(fmt.Sprintf("%d", since))
	}
	var out transparency.LogResponse
	if _, _, err := c.do(ctx, "GET", "/v1/transparency/log", query, nil, false, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
