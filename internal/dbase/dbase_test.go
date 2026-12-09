// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package dbase

import (
	"slices"
	"testing"
)

func TestRead(t *testing.T) {
	b := Build([]Field{{Name: "CALLS_BANR", Type: 'C', Length: 14}, {Name: "NAME", Type: 'C', Length: 10}},
		[][]string{{"CACM-FM     OP", "Acmé Inc"}, {"CACM-TV     AP", "Gone"}, {"CACM-DT     OP", ""}},
		1)
	tab, err := Read(b)
	if err != nil {
		t.Fatal(err)
	}
	if tab.Column("name") != 1 || tab.Column("calls_banr") != 0 || tab.Column("other") != -1 {
		t.Errorf("columns: %+v", tab.Fields)
	}
	want := [][]string{{"CACM-FM     OP", "Acmé Inc"}, {"CACM-DT     OP", ""}}
	if len(tab.Records) != 2 || !slices.Equal(tab.Records[0], want[0]) || !slices.Equal(tab.Records[1], want[1]) {
		t.Errorf("records = %q, want %q (the deleted one left out)", tab.Records, want)
	}

	if _, err := Read([]byte("short")); err == nil {
		t.Error("a short file was read")
	}
}
