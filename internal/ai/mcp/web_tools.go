// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The web interface does what the MCP tools do by calling them: the same
// checks, the same answers and the same access tiers, so a page can do no
// more than an assistant on the same connection. An action that needs the
// user's approval is answered with the question first; the page shows it,
// and the user's click on Confirm, posted with the question's digest, is the
// approval.

// webTools are the tools the pages call.
var webTools = map[string]bool{
	ToolPlanEnumeration: true, ToolStartEnumeration: true, ToolEnumerationStatus: true, ToolStopEnumeration: true,
	ToolWatchTarget: true, ToolListWatches: true, ToolStopWatch: true,
	ToolExportCheck: true, ToolDataSourceKey: true,
}

const (
	// webClient is recorded as the client that asked for an approved action,
	// and webVia as how it was approved.
	webClient      = "web"
	webVia         = "confirmed in the web interface"
	webToolTimeout = 5 * time.Minute
	maxWebToolArgs = 1 << 20
)

// webToolCall is what a page posts: a tool, its arguments and, for an
// action the user confirmed, the digest of the question they were shown.
type webToolCall struct {
	Tool    string          `json:"tool"`
	Args    json.RawMessage `json:"args"`
	Confirm string          `json:"confirm"`
	// Reviewer is the name the user gave themselves, recorded with what
	// they approve.
	Reviewer string `json:"reviewer"`
}

// maxPersonName bounds the name a user gives themselves.
const maxPersonName = 60

// personAtPage is the name a user gave themselves on a page, on one line and
// without what separates it from the rest of a record. It says who they say
// they are: the link, not the name, is what lets them decide.
func personAtPage(name string) string {
	name = strings.Join(strings.FieldsFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("()<>:;\"", r)
	}), " ")
	if r := []rune(name); len(r) > maxPersonName {
		name = strings.TrimSpace(string(r[:maxPersonName]))
	}
	return name
}

// webToolAnswer is a tool's answer, or the question an action asks first.
type webToolAnswer struct {
	Result   json.RawMessage `json:"result,omitempty"`
	Question string          `json:"question,omitempty"`
	Confirm  string          `json:"confirm,omitempty"`
}

// setTools gives the pages the tools of one tier of connection.
func (v *VizLinks) setTools(operator bool, caps []capability) {
	byName := make(map[string]capability, len(webTools))
	for _, c := range caps {
		if webTools[c.tool.Name] && c.availableTo(operator) {
			byName[c.tool.Name] = c
		}
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.tools == nil {
		v.tools = map[bool]map[string]capability{}
	}
	v.tools[operator] = byName
}

// serveTool calls one tool for a page.
func (v *VizLinks) serveTool(w http.ResponseWriter, r *http.Request, l vizLink) {
	if !jsonPost(w, r) {
		return
	}
	var call webToolCall
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWebToolArgs)).Decode(&call); err != nil {
		writeExploreError(w, http.StatusBadRequest, fmt.Errorf("the request could not be read: %w", err))
		return
	}
	access := v.webAccess(l)
	v.mu.Lock()
	c, ok := v.tools[access.Operator][call.Tool]
	v.mu.Unlock()
	if !ok {
		if webTools[call.Tool] && access.Reason != "" {
			writeExploreError(w, http.StatusForbidden, errors.New(access.Reason))
			return
		}
		writeExploreError(w, http.StatusNotFound, fmt.Errorf("the web interface has no tool %q", call.Tool))
		return
	}

	// an action outlives a closed page, as an approved one does
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), webToolTimeout)
	defer cancel()
	ans, err := callWebTool(ctx, c, call)
	if err != nil {
		writeExploreError(w, http.StatusUnprocessableEntity, err)
		return
	}
	_ = json.NewEncoder(w).Encode(ans)
}

func callWebTool(ctx context.Context, c capability, call webToolCall) (webToolAnswer, error) {
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: call.Tool, Arguments: call.Args}}
	client := webClient
	if name := personAtPage(call.Reviewer); name != "" {
		client += ":" + name
	}
	replayedClients.Store(req, client)
	defer replayedClients.Delete(req)

	var res *mcp.CallToolResult
	var err error
	if c.approve == nil {
		res, err = c.handle(ctx, req)
	} else {
		question, act, aerr := c.approve(ctx, req, toolArgs(req))
		if aerr != nil {
			return webToolAnswer{}, aerr
		}
		digest := confirmation(call.Tool, question)
		// the action is carried out only for the question the user was shown
		if !confirms(call.Confirm, digest) {
			return webToolAnswer{Question: question, Confirm: digest}, nil
		}
		res, err = act(webVia)
	}
	if err != nil {
		return webToolAnswer{}, err
	}

	var text strings.Builder
	for _, part := range res.Content {
		if t, ok := part.(*mcp.TextContent); ok {
			text.WriteString(t.Text)
		}
	}
	if res.IsError {
		return webToolAnswer{}, errors.New(strings.TrimSpace(text.String()))
	}
	raw := json.RawMessage(text.String())
	if !json.Valid(raw) {
		// a tool that answers in words
		if raw, err = json.Marshal(text.String()); err != nil {
			return webToolAnswer{}, err
		}
	}
	return webToolAnswer{Result: raw}, nil
}

// confirmation is what a page posts back to have an action carried out on
// exactly these: a tool and the question asked, or what is changed.
func confirmation(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// confirms reports whether a page posted the confirmation wanted.
func confirms(given, want string) bool {
	return subtle.ConstantTimeCompare([]byte(given), []byte(want)) == 1
}
