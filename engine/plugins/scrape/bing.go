// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package scrape

import (
	"fmt"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
)

func NewBing() et.Plugin {
	return newSearch(&search{
		name:     "Bing",
		fmtstr:   "https://www.ask.com/web?o=0&l=dir&qo=pagination&page=%d&q=site:%s -www.%s",
		position: 33,
		pages:    9,
		url: func(fmtstr string, page int, name string) string {
			return fmt.Sprintf(fmtstr, page, name, name)
		},
	}, 2*time.Second, 60)
}
