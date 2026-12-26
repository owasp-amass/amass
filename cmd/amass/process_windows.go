//go:build windows

// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os/exec"
	"syscall"
)

func initCmd(p string, args []string) *exec.Cmd {
	// start takes a first argument in quotes for the title of its window
	cmd := exec.Command("cmd", append([]string{"/C", "start", "", p, "engine"}, args...)...)

	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
	}

	return cmd
}
