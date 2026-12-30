// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	et "github.com/owasp-amass/amass/v6/engine/types"
)

// Guard is et.Guard, by the name the plugins defer it under: first, in
// every goroutine a plugin starts and in the background lanes, so that a
// panic in work outside a handler fails that work and not the engine.
var Guard = et.Guard
