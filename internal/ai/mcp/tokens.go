// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LocalAddress is where the HTTP server listens when it is told nothing: this
// computer only, where amass viz looks for it.
const LocalAddress = "127.0.0.1:18090"

// The environment the HTTP server takes its tokens from, and its clients.
const (
	TokenEnv         = "AMASS_MCP_TOKEN"
	OperatorTokenEnv = "AMASS_MCP_OPERATOR_TOKEN"
)

// tokenFiles hold, in the Amass directory, the tokens of a server whose
// environment gives none.
var tokenFiles = map[string]string{TokenEnv: ".mcp-token", OperatorTokenEnv: ".mcp-operator-token"}

// KeptToken returns the token that dir keeps for the variable env, "" when
// it keeps none.
func KeptToken(dir, env string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, tokenFiles[env]))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(data)), err
}

// KeepToken returns the token that dir keeps for the variable env, and makes
// one the first time. Only the user can read the file.
func KeepToken(dir, env string) (string, error) {
	token, err := KeptToken(dir, env)
	if token != "" || err != nil {
		return token, err
	}

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	token = hex.EncodeToString(secret)
	if err := os.WriteFile(filepath.Join(dir, tokenFiles[env]), []byte(token+"\n"), 0600); err != nil {
		return "", fmt.Errorf("keep a token for %s: %w", env, err)
	}
	return token, nil
}
