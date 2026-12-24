// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0
package confighelp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"gopkg.in/yaml.v3"
)

// Files are the saved configurations: those in the folder of Current, the
// one in use.
type Files struct {
	Current string
}

// File is a saved configuration as a list shows it.
type File struct {
	Name     string    `json:"name"`
	InUse    bool      `json:"in_use,omitempty"`
	Modified time.Time `json:"modified"`
}

const (
	maxConfigSize = 1 << 20
	// previousSuffix names what a file held before it was last saved.
	previousSuffix = ".previous"
)

// configName is a name a saved configuration may have: one file of the
// folder, never a path.
var configName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.ya?ml$`)

// topSettings are the names a configuration may hold at its top.
var topSettings = []string{"seed", "scope", "options", "transformations", "active", "background_hold"}

// ErrChanged is returned when a file is not what the change was made from.
var ErrChanged = errors.New("the file was changed since you opened it; open it again and make your changes there")

// InUse is the name of the file in use.
func (f Files) InUse() string { return filepath.Base(f.Current) }

// Path is where a named file is.
func (f Files) Path(name string) (string, error) {
	if f.Current == "" {
		return "", errors.New("this server has no configuration file")
	}
	if name == f.InUse() {
		return f.Current, nil
	}
	if !configName.MatchString(name) {
		return "", errors.New("a configuration file's name has letters, digits, dots, dashes and underscores, " +
			"and ends in .yaml")
	}
	return filepath.Join(filepath.Dir(f.Current), name), nil
}

// List returns the saved configurations, the one in use first. Other YAML
// files of the folder are left out.
func (f Files) List() ([]File, error) {
	if f.Current == "" {
		return []File{}, nil
	}
	entries, err := os.ReadDir(filepath.Dir(f.Current))
	if err != nil {
		return nil, err
	}
	out := []File{}
	for _, e := range entries {
		inUse := e.Name() == f.InUse()
		if !inUse && (!e.Type().IsRegular() || !configName.MatchString(e.Name())) {
			continue
		}
		content, _, err := f.Read(e.Name())
		if err != nil || (!inUse && !holdsSettings(content)) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, File{Name: e.Name(), InUse: inUse, Modified: info.ModTime()})
	}
	slices.SortStableFunc(out, func(a, b File) int {
		if a.InUse != b.InUse {
			if a.InUse {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// holdsSettings reports whether a YAML file is a configuration.
func holdsSettings(content string) bool {
	var m map[string]any
	if yaml.Unmarshal([]byte(content), &m) != nil {
		return false
	}
	return slices.ContainsFunc(topSettings, func(k string) bool { _, ok := m[k]; return ok })
}

// Read returns a named file and the version it is, to save it from.
func (f Files) Read(name string) (string, string, error) {
	path, err := f.Path(name)
	if err != nil {
		return "", "", err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", "", fmt.Errorf("there is no configuration file %s", name)
	}
	if name != f.InUse() && !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("%s is not a file of its own", name)
	}
	if info.Size() > maxConfigSize {
		return "", "", fmt.Errorf("%s is too large to be a configuration", name)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	return string(raw), version(raw), nil
}

func version(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:12])
}

// Writable reports whether files can be saved in the folder.
func (f Files) Writable() bool {
	if f.Current == "" {
		return false
	}
	probe, err := os.CreateTemp(filepath.Dir(f.Current), ".amass-*")
	if err != nil {
		return false
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	return true
}

// Save writes a configuration under a name. from is the version the file
// was read at, empty for a file that is not there yet; a file that is no
// longer that is left alone. What the file held is kept beside it.
func (f Files) Save(name, content, from string) error {
	path, err := f.Path(name)
	if err != nil {
		return err
	}
	if err := (ProposedEdit{Content: content, Path: path}).Validate(); err != nil {
		return err
	}

	was, at, err := f.Read(name)
	if from == "" {
		if _, serr := os.Lstat(path); serr == nil {
			return fmt.Errorf("there is a file %s already; choose another name, or open it and change it", name)
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, werr := file.WriteString(content)
		return errors.Join(werr, file.Close())
	}
	if err != nil {
		return err
	}
	if at != from {
		return ErrChanged
	}
	if bytes.Equal([]byte(was), []byte(content)) {
		return nil
	}

	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+previousSuffix, []byte(was), 0o600); err != nil {
		return fmt.Errorf("what the file held could not be kept: %w", err)
	}
	// written in place, so its owner and mode stay
	return os.WriteFile(path, []byte(content), info.Mode().Perm())
}

// Load loads a named file as an enumeration uses it: with its own settings,
// and the database, engine and review journal of the file in use.
func (f Files) Load(dir, name string) (*config.Config, error) {
	path, err := f.Path(name)
	if err != nil {
		return nil, err
	}
	main := config.NewConfig()
	if err := config.AcquireConfig(dir, f.Current, main); err != nil {
		return nil, err
	}
	if name == f.InUse() {
		return main, nil
	}

	if _, _, err := f.Read(name); err != nil {
		return nil, err
	}
	cfg := config.NewConfig()
	if err := config.AcquireConfig(dir, path, cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	cfg.UseStoreOf(main)
	return cfg, nil
}
