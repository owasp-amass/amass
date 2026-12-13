// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import "fmt"

// DocumentReadsOption is the option that sets how many documents one run
// reads at once.
const DocumentReadsOption = "document_reads"

// How many documents a run reads at once when options.document_reads is not
// set, and the most it accepts.
const (
	DefaultDocumentReads = 6
	MaxDocumentReads     = 16
)

// loadDocumentSettings reads options.document_reads: a whole number from 1
// to MaxDocumentReads.
func (c *Config) loadDocumentSettings(cfg *Config) error {
	raw, ok := c.Options[DocumentReadsOption]
	if !ok {
		return nil
	}

	n, ok := raw.(int)
	if !ok || n < 1 || n > MaxDocumentReads {
		return fmt.Errorf("%s must be a whole number from 1 to %d", DocumentReadsOption, MaxDocumentReads)
	}

	c.DocumentReads = &n
	return nil
}

// DocumentReadLimit returns how many documents a run reads at once:
// options.document_reads, or DefaultDocumentReads when it is not set.
func (c *Config) DocumentReadLimit() int {
	if c == nil || c.DocumentReads == nil {
		return DefaultDocumentReads
	}
	return *c.DocumentReads
}
