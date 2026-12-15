// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"
)

// ReconcileDescription says what amass reconcile does.
const ReconcileDescription = "Compare what Amass found with what another system lists: an inventory file, NetBox, " +
	"ServiceNow, Jira Assets, or the DNS zones and public addresses of an AWS, Azure, Google Cloud or Cloudflare " +
	"account; it changes neither"

// ReconcileWorkflow runs amass reconcile.
func ReconcileWorkflow(_ string, args []string) {
	if err := RunReconcile(os.Stdin, os.Stdout, os.Stderr, args); err != nil {
		fmt.Fprintln(os.Stderr, "amass reconcile:", err)
		os.Exit(1)
	}
}

// RunReconcile runs amass reconcile [flags]: what amass export reconcile
// does, with only the flags it reads. It reads the other system and the
// Asset Database, and changes neither.
func RunReconcile(in io.Reader, out, errout io.Writer, args []string) error {
	if len(args) > 0 && args[0] == "reconcile" {
		// amass reconcile reconcile, as amass export reconcile is written
		args = args[1:]
	}
	return run("reconcile", in, out, errout, append(append([]string{}, args...), "export-reconcile"), "")
}
