// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/owasp-amass/amass/v5/config"
	apiclient "github.com/owasp-amass/amass/v5/engine/api/client"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	oam "github.com/owasp-amass/open-asset-model"
)

const MaxBulkItems = 1000

type Client struct {
	base string
	// auth holds the credentials the engine requires of clients on other
	// hosts, or nil. They are sent as a header and kept out of base, so
	// they never appear in an error or a log line that names the URL.
	auth       *amasshttp.BasicAuth
	httpClient *http.Client
	wsClient   *websocket.Conn
	done       chan struct{}
}

type CreateSessionResponse struct {
	SessionToken string `json:"sessionToken"`
	// JobID is the job the session works on: its own token, or a running
	// job of the same scope that it joined, taking that job's configuration.
	JobID  string `json:"jobId,omitempty"`
	Joined bool   `json:"joined,omitempty"`
	// DataDir is the directory on the engine's host with the session's local
	// database; a database server has none.
	DataDir string `json:"dataDir,omitempty"`
}

type ListSessionsResponse struct {
	SessionTokens []string `json:"sessionTokens"`
}

type AddAssetResponse struct {
	EntityID string `json:"entityID"`
}

// Bulk typed add: {"items":[ <OAM obj>, <OAM obj>, ... ]}
// where each item is arbitrary JSON object without "type".
type BulkAddAssetsRequest struct {
	Items []json.RawMessage `json:"items"`
}

type BulkAddAssetsResponse struct {
	Ingested int64 `json:"ingested"`
	Stored   int64 `json:"stored"`
	Failed   int64 `json:"failed"`
}

// NewClient returns a pointer to a Client struct for the specified server
// URL. The client sends the credentials the URL carries (user:password@host)
// or, when it carries none, those in AMASS_ENGINE_USER and
// AMASS_ENGINE_PASSWORD (config.EngineCredentials).
func NewClient(server string) (*Client, error) {
	c := &Client{httpClient: amasshttp.DefaultClient, done: make(chan struct{})}

	if u, err := url.Parse(server); err == nil && u.User != nil {
		if pass, _ := u.User.Password(); u.User.Username() != "" && pass != "" {
			c.auth = &amasshttp.BasicAuth{Username: u.User.Username(), Password: pass}
		}
		u.User = nil
		server = u.String()
	}
	if user, pass, ok := config.EngineCredentials(); ok && c.auth == nil {
		c.auth = &amasshttp.BasicAuth{Username: user, Password: pass}
	}

	c.base = strings.TrimSuffix(server, "/") + "/api/v1"
	return c, nil
}

// Address returns the engine's URL without the credentials, for messages.
func (c *Client) Address() string {
	return strings.TrimSuffix(c.base, "/api/v1")
}

// request sends r to the engine with the client's credentials.
func (c *Client) request(ctx context.Context, r *amasshttp.Request) (*amasshttp.Response, error) {
	r.Auth = c.auth
	return amasshttp.RequestWebPage(ctx, c.httpClient, r)
}

// Close terminates any open connections associated with the client.
func (c *Client) Close() {
	close(c.done)
}

// HealthCheck returns true when the client was able to reach the server.
func (c *Client) HealthCheck(ctx context.Context) bool {
	resp, err := c.request(ctx, &amasshttp.Request{URL: c.base + "/health"})
	if err != nil {
		return false
	}
	return resp.StatusCode == http.StatusOK
}

// Creates a new session on the server with the provided configuration.
func (c *Client) CreateSession(ctx context.Context, config *config.Config) (uuid.UUID, error) {
	out, err := c.NewSession(ctx, config)
	if err != nil {
		return uuid.UUID{}, err
	}
	return uuid.Parse(out.SessionToken)
}

// NewSession creates a new session on the server with the provided
// configuration, and returns its token with the job it works on: its own, or
// a running job of the same scope that it joined.
func (c *Client) NewSession(ctx context.Context, config *config.Config) (*CreateSessionResponse, error) {
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}

	resp, err := c.request(ctx, &amasshttp.Request{
		Method: http.MethodPost,
		Body:   string(raw),
		URL:    c.base + "/sessions",
		Header: amasshttp.Header{"Content-Type": []string{"application/json"}},
	})
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusCreated {
		return nil, statusError("createSession", resp)
	}

	var out CreateSessionResponse
	if err := json.Unmarshal([]byte(resp.Body), &out); err != nil {
		return nil, err
	}
	if _, err := uuid.Parse(out.SessionToken); err != nil {
		return nil, err
	}
	return &out, nil
}

// Lists the active session and associated tokens on the server.
func (c *Client) ListSessions(ctx context.Context) ([]uuid.UUID, error) {
	resp, err := c.request(ctx, &amasshttp.Request{URL: c.base + "/sessions/list"})
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, statusError("listSessions", resp)
	}

	var out ListSessionsResponse
	if err := json.Unmarshal([]byte(resp.Body), &out); err != nil {
		return nil, err
	}

	tokens := make([]uuid.UUID, 0, len(out.SessionTokens))
	for _, t := range out.SessionTokens {
		token, err := uuid.Parse(t)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, token)
	}
	return tokens, nil
}

// Terminates the session associated with the provided token.
func (c *Client) TerminateSession(ctx context.Context, token uuid.UUID) error {
	resp, err := c.request(ctx, &amasshttp.Request{
		Method: http.MethodDelete,
		URL:    c.base + "/sessions/" + token.String(),
	})
	if err != nil {
		return err
	}

	if resp.StatusCode != http.StatusNoContent {
		return statusError("terminateSession", resp)
	}
	return nil
}

// Retrieves statistics for the session associated with the provided token.
func (c *Client) SessionStats(ctx context.Context, token uuid.UUID) (*et.SessionStats, error) {
	resp, err := c.request(ctx,
		&amasshttp.Request{URL: c.base + "/sessions/" + token.String() + "/stats"})
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, statusError(token.String()+"/stats", resp)
	}

	var st et.SessionStats
	if err := json.Unmarshal([]byte(resp.Body), &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// SessionWorkers retrieves the workers of the job the session works on,
// which is empty when the engines share no work.
func (c *Client) SessionWorkers(ctx context.Context, token uuid.UUID) ([]et.WorkerStats, error) {
	resp, err := c.request(ctx,
		&amasshttp.Request{URL: c.base + "/sessions/" + token.String() + "/workers"})
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, statusError(token.String()+"/workers", resp)
	}

	var out struct {
		Workers []et.WorkerStats `json:"workers"`
	}
	if err := json.Unmarshal([]byte(resp.Body), &out); err != nil {
		return nil, err
	}
	return out.Workers, nil
}

// SessionStanding explains where the stored asset with the ID stands with
// the session's scope.
func (c *Client) SessionStanding(ctx context.Context, token uuid.UUID, entityID string) (*et.StandingReport, error) {
	u := c.base + "/sessions/" + token.String() + "/standing/" + url.PathEscape(entityID)
	resp, err := c.request(ctx, &amasshttp.Request{URL: u})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, statusError(token.String()+"/standing", resp)
	}

	var out et.StandingReport
	if err := json.Unmarshal([]byte(resp.Body), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Retrieves scope for the session associated with the provided token.
func (c *Client) SessionScope(ctx context.Context, token uuid.UUID, atype oam.AssetType) ([]oam.Asset, error) {
	sessionID := token.String()
	atypestr := strings.ToLower(string(atype))
	u := fmt.Sprintf("%s/sessions/%s/scope/%s", c.base, sessionID, atypestr)
	resp, err := c.request(ctx, &amasshttp.Request{URL: u})
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, statusError(token.String()+"/scope", resp)
	}

	reader := strings.NewReader(resp.Body)
	readCloser := io.NopCloser(reader)
	defer func() { _ = readCloser.Close() }()

	return apiclient.DecodeAssetsForScopeEndpoint(atype, readCloser)
}

// Creates a new asset on the server associated with the provided token.
func (c *Client) CreateAsset(ctx context.Context, token uuid.UUID, asset oam.Asset) (string, error) {
	atype := strings.ToLower(string(asset.AssetType()))
	raw, err := asset.JSON()
	if err != nil {
		return "", err
	}

	sessionID := token.String()
	u := fmt.Sprintf("%s/sessions/%s/assets/%s", c.base, sessionID, atype)
	resp, err := c.request(ctx, &amasshttp.Request{
		URL:    u,
		Body:   string(raw),
		Method: http.MethodPost,
		Header: amasshttp.Header{"Content-Type": []string{"application/json"}},
	})
	if err != nil {
		return "", err
	}

	if resp.StatusCode != http.StatusOK {
		return "", statusError("createAsset", resp)
	}

	var r AddAssetResponse
	if err := json.Unmarshal([]byte(resp.Body), &r); err != nil {
		return "", err
	}
	return r.EntityID, nil
}

// Creates multiple assets in bulk on the server associated with the provided token.
func (c *Client) CreateAssetsBulk(ctx context.Context, token uuid.UUID, atype string, assets []oam.Asset) (int, error) {
	atype = strings.ToLower(strings.TrimSpace(atype))

	if atype == "" {
		return 0, fmt.Errorf("CreateAssetsBulk: asset type required")
	}
	if len(assets) > MaxBulkItems {
		return 0, fmt.Errorf("CreateAssetsBulk: too many items; max=%d", MaxBulkItems)
	}

	items := make([]json.RawMessage, 0, len(assets))
	for _, asset := range assets {
		if !strings.EqualFold(atype, string(asset.AssetType())) {
			return 0, fmt.Errorf("CreateAssetsBulk: mixed asset types not allowed")
		}

		raw, err := asset.JSON()
		if err != nil {
			return 0, err
		}
		items = append(items, json.RawMessage(raw))
	}

	sessionID := token.String()
	body, _ := json.Marshal(BulkAddAssetsRequest{Items: items})
	u := fmt.Sprintf("%s/sessions/%s/assets/%s:bulk", c.base, sessionID, atype)
	resp, err := c.request(ctx, &amasshttp.Request{
		URL:    u,
		Body:   string(body),
		Method: http.MethodPost,
		Header: amasshttp.Header{"Content-Type": []string{"application/json"}},
	})
	if err != nil {
		return 0, err
	}

	if resp.StatusCode != http.StatusOK {
		return 0, statusError("addAssetsBulk", resp)
	}

	var out BulkAddAssetsResponse
	if err := json.Unmarshal([]byte(resp.Body), &out); err != nil {
		return 0, err
	}
	return int(out.Stored), nil
}

// Subscribe to receive a stream of log messages from the server.
func (c *Client) Subscribe(ctx context.Context, token uuid.UUID) (<-chan string, error) {
	u, err := url.Parse(c.base)
	if err != nil {
		return nil, err
	}

	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	}

	sessionID := token.String()
	u.Path += "/sessions/" + sessionID + "/ws/logs"

	// a WebSocket URL may not carry credentials; they go in the header
	var header http.Header
	if c.auth != nil {
		header = http.Header{}
		req := &http.Request{Header: header}
		req.SetBasicAuth(c.auth.Username, c.auth.Password)
	}

	conn, _, err := websocket.DefaultDialer.DialContext(ctx, u.String(), header)
	if err != nil {
		return nil, err
	}
	c.wsClient = conn

	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)

	ch := make(chan string)
	// Receive go routine
	go func() {
		for {
			select {
			case <-c.done:
				_ = c.wsClient.WriteMessage(websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"))
				return
			case <-interrupt:
				_ = c.wsClient.WriteMessage(websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"))
				return
			default:
				_, message, err := c.wsClient.ReadMessage()
				if err != nil {
					return
				}
				ch <- string(message)
			}
		}
	}()
	return ch, nil
}

// statusError reports an unexpected status, with the server's error message
// when its answer carries one.
func statusError(op string, resp *amasshttp.Response) error {
	if msg, err := readJSONError(resp.Body); err == nil && msg != "" {
		return fmt.Errorf("%s: status=%s error=%s", op, resp.Status, msg)
	}
	return fmt.Errorf("%s: status=%s", op, resp.Status)
}

func readJSONError(content string) (string, error) {
	var errResp struct {
		Message string `json:"error"`
	}
	if err := json.Unmarshal([]byte(content), &errResp); err != nil {
		return "", err
	}
	return errResp.Message, nil
}
