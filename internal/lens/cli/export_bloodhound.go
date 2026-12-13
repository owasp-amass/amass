// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/owasp-amass/amass/v5/internal/aim"
	"github.com/owasp-amass/amass/v5/internal/export/bloodhound"
	"github.com/owasp-amass/amass/v5/internal/graph"
)

// exportBloodHound writes what root holds, and what was found about it,
// as a graph BloodHound ingests: its names, addresses, networks,
// autonomous systems and services with how they connect, and each
// finding on the asset it is about. A service last seen before since is
// left out; zero keeps every service. It reads only, and holds what it
// writes to the engagement's scope.
func exportBloodHound(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, since time.Time, d delivery) error {
	made, err := aim.BloodHound(ctx, g, schema, root, req.aimRequest(since))
	if err != nil {
		return err
	}
	return d.deliverAimed(made, req)
}

// writeDefinition writes the extension definition BloodHound installs
// to find paths through the graphs amass export bloodhound writes: to
// the file named, or else to out. It is the same for every subject, so
// none is named, and no database is read.
func writeDefinition(operation, domain, org, path string, out io.Writer) error {
	switch {
	case operation != "export-bloodhound":
		return errors.New("-definition is for amass export bloodhound")
	case domain != "" || org != "":
		return errors.New("the BloodHound extension definition is the same for every subject: leave out -d and -org")
	case path == "":
		return bloodhound.WriteDefinition(out)
	}
	return writeOwnerFile(path, bloodhound.WriteDefinition)
}
