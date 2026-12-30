// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"gopkg.in/yaml.v3"
)

// CheckSettings runs some sanity checks on the configuration options selected.
func (c *Config) CheckSettings() error {
	if c.BruteForcing {
		if c.Passive {
			return errors.New("brute forcing cannot be performed without DNS resolution")
		}
	}
	if c.Passive && c.Active {
		return errors.New("active enumeration cannot be performed without DNS resolution")
	}
	if c.AI != nil {
		if err := c.AI.Documents.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// LoadSettings parses settings from an .yaml file and assigns them to the Config.
func (c *Config) LoadSettings(path string) error {
	// Determine and store the absolute path of the config file
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		_ = c.LoadDatabaseEnvSettings()
		_ = c.LoadEngineEnvSettings()
		return fmt.Errorf("failed to get absolute path of the configuration file: %v", err)
	}
	c.Filepath = absolutePath

	// Open the configuration file
	data, err := os.ReadFile(c.Filepath)
	if err != nil {
		_ = c.LoadDatabaseEnvSettings()
		_ = c.LoadEngineEnvSettings()
		return fmt.Errorf("failed to load the main configuration file: %v", err)
	}
	return c.loadData(data)
}

// LoadDraft loads data as LoadSettings would load it from the file at path,
// which need not exist: the files it names are read from beside it.
func (c *Config) LoadDraft(path string, data []byte) error {
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	c.Filepath = absolutePath
	return c.loadData(data)
}

// loadData applies the settings of the file at c.Filepath.
func (c *Config) loadData(data []byte) error {
	if err := yaml.Unmarshal(data, c); err != nil {
		_ = c.LoadDatabaseEnvSettings()
		_ = c.LoadEngineEnvSettings()
		return fmt.Errorf("error mapping configuration settings to internal values: %v", err)
	}
	if err := refuseTopLevelAI(data); err != nil {
		return err
	}
	if err := refuseV5Settings(c.Filepath, data); err != nil {
		return err
	}

	if err := c.loadSeedandScopeSettings(); err != nil {
		return err
	}

	loads := []func(cfg *Config) error{
		c.loadAISettings,
		c.loadAlterationSettings,
		c.loadBruteForceSettings,
		c.loadDatabaseSettings,
		c.loadResolverSettings,
		c.loadNetworkSettings,
		c.loadTransformSettings,
		c.loadEngineSettings,
		c.loadActiveSettings,
		c.loadBackgroundSettings,
		c.loadDocumentSettings,
		c.loadJobSettings,
		c.loadHubSettings,
		c.loadAliasSettings,
		c.loadExamineSettings,
		c.loadExpansionSettings,
		c.loadEvidenceAgeSettings,
		c.loadSweepSettings,
		c.loadCROWlerSettings,
		c.loadSecretsSettings,
		c.loadExportSettings,
		c.loadDispatchSettings,
	}
	for _, load := range loads {
		if err := load(c); err != nil {
			return err
		}
	}

	return nil
}

// AbsPathFromConfigDir Creates a file path that is relative the the configuration file location.
// If the path is already absolute, return it as is.
func (c *Config) AbsPathFromConfigDir(path string) (string, error) {
	// If the path is already absolute, return it as is
	if filepath.IsAbs(path) {
		// Check if the file exists
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return "", fmt.Errorf("file does not exist: %v", err)
		}

		return path, nil
	}
	// Get the directory of the current config file
	cfgDir := filepath.Dir(c.Filepath)
	// Clean the incoming path to ensure it doesn't have any problematic elements
	cleanPath := filepath.Clean(path)
	// Construct the absolute path by joining the config directory and the relative path
	absPath := filepath.Join(cfgDir, cleanPath)
	// Check if the file exists
	if _, err := os.Stat(absPath); os.IsNotExist(err) {
		return "", fmt.Errorf("file does not exist: %v", err)
	}
	return absPath, nil
}

// AcquireConfig populates the Config struct provided by the Config argument.
func AcquireConfig(dir, file string, cfg *Config) error {
	var path, dircfg, syscfg string

	cfg.Dir = OutputDirectory(dir)
	if finfo, err := os.Stat(cfg.Dir); cfg.Dir != "" && !os.IsNotExist(err) && finfo.IsDir() {
		dircfg = filepath.Join(cfg.Dir, defaultCfgFile)
	}

	if runtime.GOOS != "windows" {
		syscfg = filepath.Join(filepath.Join(systemCfgDir, outputDirName), defaultCfgFile)
	}

	if file != "" {
		path = file
	} else if f, set := os.LookupEnv(cfgEnvironVar); set {
		path = f
	} else if _, err := os.Stat(dircfg); err == nil {
		path = dircfg
	} else if _, err := os.Stat(syscfg); err == nil {
		path = syscfg
	}

	if path == "" {
		_ = cfg.LoadDatabaseEnvSettings()
		_ = cfg.LoadEngineEnvSettings()
		return ErrNoConfig
	}
	return cfg.LoadSettings(path)
}
