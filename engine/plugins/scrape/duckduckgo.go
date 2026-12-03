// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scrape

import (
	"fmt"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
)

func NewDuckDuckGo() et.Plugin {
	return newSearch(&search{
		name:     "DuckDuckGo",
		fmtstr:   "https://html.duckduckgo.com/html/?q=site:%s -site:www.%s",
		position: 35,
		pages:    1,
		url: func(fmtstr string, _ int, name string) string {
			return fmt.Sprintf(fmtstr, name, name)
		},
	}, 2*time.Second, 60)
}
