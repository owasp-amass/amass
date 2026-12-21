// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"database/sql"
	"errors"
	"strings"
)

// MissingEntity reports whether a lookup error means the entity is not
// stored, as the SQL backends report it, and not that the database could
// not be read.
func MissingEntity(err error) bool {
	return err != nil && (errors.Is(err, sql.ErrNoRows) || strings.Contains(strings.ToLower(err.Error()), "no rows"))
}
