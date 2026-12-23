// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	mailAddress = regexp.MustCompile(`([A-Za-z0-9])[A-Za-z0-9._%+-]*@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)
	// phoneNumber is a number written with its country code, or as North
	// American numbers are: in three groups, or with its area code in
	// parentheses.
	phoneNumber = regexp.MustCompile(`\+\d[\d .()-]{6,16}\d|\(\d{3}\) ?\d{3}[ .-]\d{4}\b|\b\d{3}[.-]\d{3}[.-]\d{4}\b`)
)

// MaskContacts masks the email addresses and phone numbers in a listing of
// proposals: an address keeps its first letter and its domain, which is
// what a decision rests on, and a number its last two digits. One proposal
// shown in full keeps them.
func MaskContacts(text string) string {
	text = mailAddress.ReplaceAllString(text, "$1***@$2")
	return phoneNumber.ReplaceAllStringFunc(text, func(n string) string {
		digits := 0
		for _, r := range n {
			if unicode.IsDigit(r) {
				digits++
			}
		}
		if digits < 8 {
			return n // a score or a count, not a number to call
		}
		return strings.Map(func(r rune) rune {
			if !unicode.IsDigit(r) {
				return r
			}
			if digits--; digits < 2 {
				return r
			}
			return '*'
		}, n)
	})
}
