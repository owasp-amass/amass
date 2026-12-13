// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// postTimeout bounds one request.
	postTimeout = 30 * time.Second
	// maxReply is how much of an answer is read, and maxRefusal how much
	// of a refusal is reported.
	maxReply   = 1 << 16
	maxRefusal = 300
)

// Post sends a JSON body to an address and returns what was answered. An
// address that is itself a secret (a webhook's) is never repeated: an
// error names the host alone, with the status and the start of what was
// said. client may be nil.
func Post(ctx context.Context, client *http.Client, address string, body any) ([]byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: postTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("the address is not one a request can be sent to")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "amass-export")
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return nil, fmt.Errorf("%s did not answer: %w", req.URL.Host, uerr.Err)
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		said := strings.Join(strings.Fields(string(reply)), " ")
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return nil, fmt.Errorf("%s answered %s: %s", req.URL.Host, resp.Status, said)
	}
	return reply, nil
}
