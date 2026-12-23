// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/resources"
)

func CreateOutputDirectory(dirpath string) error {
	// Prepare output file paths
	dir := config.OutputDirectory(dirpath)
	if dir == "" {
		return errors.New("failed to obtain the path for the output directory")
	}
	// If the directory does not yet exist, create it
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("mkdir failed for %s: %v", dir, err)
	}
	// ensure that the permissions are set correctly
	if err := os.Chmod(dir, 0755); err != nil {
		return fmt.Errorf("failed to set permissions to 0755 for %s: %v", dir, err)
	}
	return nil
}

// CreateDefaultConfigFiles writes the default configuration files that are
// not in the directory yet. One an earlier release wrote and nobody changed
// is replaced; a file of the user's is never touched.
func CreateDefaultConfigFiles(dirpath string) error {
	for _, name := range resources.DefaultFilesList {
		path := filepath.Join(dirpath, name)
		if have, err := os.ReadFile(path); err == nil {
			if !resources.IsEarlierDefault(name, have) {
				continue
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			continue // there, and not ours to judge
		}

		data, err := resources.GetResourceFileData(name)
		if err != nil {
			return fmt.Errorf("failed to obtain the embedded file %s: %v", name, err)
		}
		if err := os.WriteFile(path, data, 0644); err != nil {
			return fmt.Errorf("failed to create the output file %s: %v", path, err)
		}
	}
	return nil
}

// UnreadKeysNotice says that the directory holds a data sources file of the
// user's, which Amass no longer reads, and what to do with its keys. It is
// empty when there is none, or only the one an earlier release wrote.
func UnreadKeysNotice(dirpath string) string {
	const name = "datasources.yaml"
	path := filepath.Join(dirpath, name)
	data, err := os.ReadFile(path)
	if err != nil || resources.IsEarlierDefault(name, data) {
		return ""
	}
	return path + " is no longer read. Store each of its keys with \"amass secrets set <source> apikey\", then " +
		"delete the file."
}
