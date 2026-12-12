// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/review"
)

// approveNameKind decides a pending name proposal as a person or an
// organization and writes the record for it; with it, every pending proposal
// of the same name in the same field, unless only is set. writtenAs is how a
// person's name is written, for one the rules cannot split.
func approveNameKind(ctx context.Context, w review.NameKindApplier, j *review.Journal, id, as, writtenAs,
	reviewer string, only bool, out io.Writer) error {
	if j == nil {
		return errors.New("-journal required")
	}
	if as == "" {
		return fmt.Errorf("say what %s names with -as %s or -as %s", id, review.NameKindPerson,
			review.NameKindOrganization)
	}

	outcomes, err := review.ApplyNameKindGroup(ctx, w, j, id, as, writtenAs, reviewer, 100, "", only)
	if errors.Is(err, oamrepo.ErrNotAPersonName) && writtenAs == "" {
		err = fmt.Errorf("%w; say how the name is written with -name, such as -name \"Pat Lee\"", err)
	}
	for _, o := range outcomes {
		verb := "Linked the existing"
		if o.Created {
			verb = "Created the"
		}
		if _, werr := fmt.Fprintf(out, "%s %s [%s] for %s. Undo with `amass review retract %s`.\n",
			verb, as, o.EntityID, o.ProposalID, o.ProposalID); werr != nil && err == nil {
			err = werr
		}
	}
	return err
}

// rejectNameKind records that a pending name stays a name on its record;
// with it, every pending proposal of the same name in the same field, unless
// only is set.
func rejectNameKind(j *review.Journal, id, reviewer string, only bool, out io.Writer) error {
	ids, err := review.RejectNameKindGroup(j, id, reviewer, only)
	for _, rid := range ids {
		if _, werr := fmt.Fprintf(out, "Rejected %s; the name stays on its record and nothing was written.\n",
			rid); werr != nil && err == nil {
			err = werr
		}
	}
	return err
}

// retractNameKind undoes an applied name proposal.
func retractNameKind(ctx context.Context, w review.NameKindApplier, j *review.Journal, id, reviewer string,
	out io.Writer) error {
	if j == nil {
		return errors.New("-journal required")
	}
	if id == "" || reviewer == "" {
		return errors.New("the proposal's ID and -reviewer are required")
	}

	if err := review.RetractNameKind(ctx, w, j, id, reviewer); err != nil {
		return err
	}

	_, err := fmt.Fprintf(out, "Retracted %s; the name is kept on its record again.\n", id)
	return err
}
