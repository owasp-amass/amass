// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scrape

import (
	"fmt"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
)

func NewSiteDossier() et.Plugin {
	return newSearch(&search{
		name:     "SiteDossier",
		fmtstr:   "http://www.sitedossier.com/parentdomain/%s/%d",
		position: 37,
		pages:    19,
		url: func(fmtstr string, page int, name string) string {
			return fmt.Sprintf(fmtstr, name, page)
		},
	}, 4*time.Second, 60)
}
