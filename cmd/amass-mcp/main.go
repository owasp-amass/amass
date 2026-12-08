// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Command amass-mcp is a dedicated stdio MCP entry point. It must never
// print banners or status messages to stdout (reserved for JSON-RPC).
//
// With -relay <url> it serves no tools itself: it relays the stdio client
// to the Amass MCP HTTP server at url (amass-mcp-http), with the token in
// AMASS_MCP_TOKEN, or AMASS_MCP_OPERATOR_TOKEN with -operator. A client
// that only starts local commands then gets that server's tools and the
// drawing links it serves.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/owasp-amass/amass/v5/internal/ai/cli"
	"github.com/owasp-amass/amass/v5/internal/ai/mcprelay"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
)

func main() {
	endpoint, operator, err := relayFlags(os.Args[1:])
	if err == nil && endpoint != "" {
		err = relay(endpoint, operator)
	} else if err == nil {
		args := append(append([]string(nil), os.Args[1:]...), "mcp")
		err = cli.Run(os.Stdin, os.Stdout, os.Stderr, args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "amass-mcp:", amasshttp.Scrub(err.Error()))
		os.Exit(1)
	}
}

// relayFlags returns the endpoint of -relay, and whether -operator was
// given with it; the endpoint is "" when the arguments do not relay.
func relayFlags(args []string) (string, bool, error) {
	relaying := false
	for _, a := range args {
		name := strings.SplitN(strings.TrimLeft(a, "-"), "=", 2)[0]
		if strings.HasPrefix(a, "-") && name == "relay" {
			relaying = true
		}
	}
	if !relaying {
		return "", false, nil
	}

	fs := flag.NewFlagSet("amass-mcp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	endpoint := fs.String("relay", "", "Relay to the Amass MCP HTTP server at this URL")
	operator := fs.Bool("operator", false, "Relay with the operator token")
	if err := fs.Parse(args); err != nil {
		return "", false, fmt.Errorf("relay: %w", err)
	}
	if fs.NArg() > 0 {
		return "", false, fmt.Errorf("relay: unexpected arguments %q", fs.Args())
	}
	if !strings.HasPrefix(*endpoint, "http://") && !strings.HasPrefix(*endpoint, "https://") {
		return "", false, errors.New("relay: -relay needs the MCP endpoint's http(s) URL")
	}
	return *endpoint, *operator, nil
}

// relay relays stdin and stdout to the HTTP server until the client leaves.
func relay(endpoint string, operator bool) error {
	env := "AMASS_MCP_TOKEN"
	if operator {
		env = "AMASS_MCP_OPERATOR_TOKEN"
	}
	token := os.Getenv(env)
	if token == "" {
		return fmt.Errorf("relay: %s is not set", env)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r := &mcprelay.Relay{Endpoint: endpoint, Token: token}
	return r.Run(ctx, os.Stdin, os.Stdout)
}
