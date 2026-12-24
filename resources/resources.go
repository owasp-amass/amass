// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package resources

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
	"sync"
)

//go:embed alterations.txt config.yaml earlier_defaults.json namelist.txt examples/*.yaml
var resourceFS embed.FS

var DefaultFilesList = []string{
	"alterations.txt",
	"config.yaml",
	"namelist.txt",
}

func GetResourceFile(path string) (fs.File, error) {
	file, err := resourceFS.Open(path)

	if err != nil {
		return nil, fmt.Errorf("failed to obtain the embedded file: %s: %v", path, err)
	}

	return file, err
}

// Examples are the names of the example configurations, which
// GetResourceFileData reads as examples/<name>.
func Examples() ([]string, error) {
	entries, err := resourceFS.ReadDir("examples")
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out, nil
}

func GetResourceFileData(path string) ([]byte, error) {
	return resourceFS.ReadFile(path)
}

var earlierDefaults = sync.OnceValue(func() map[string][]string {
	data, err := resourceFS.ReadFile("earlier_defaults.json")
	if err != nil {
		panic("earlier_defaults.json: " + err.Error())
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		panic("earlier_defaults.json: " + err.Error())
	}
	out := map[string][]string{}
	for name, v := range raw {
		sums, _ := v.([]any)
		for _, sum := range sums {
			out[name] = append(out[name], fmt.Sprint(sum))
		}
	}
	return out
})

// IsEarlierDefault reports whether data is the file name exactly as an
// earlier release wrote it (earlier_defaults.json), with nothing of the
// user's in it. Windows line endings, which a build from a checkout there
// gives it, make no difference.
func IsEarlierDefault(name string, data []byte) bool {
	sum := sha256.Sum256(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")))
	return slices.Contains(earlierDefaults()[name], hex.EncodeToString(sum[:]))
}
