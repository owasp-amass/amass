// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// Valid mock YAML configuration for testing
var validMockConfigYAML = []byte(`
options:
  engine: "http://username:password@127.0.0.1:80/path?option1=value1"
`)

// Invalid mock YAML configuration (non-string engine value)
var invalidTypeMockConfigYAML = []byte(`
options:
  engine: 123
`)

// Invalid mock YAML configuration (malformed YAML)
var malformedMockConfigYAML = []byte(`
	options
  engine "http://username:password@127.0.0.1:80/path?option1=value1"
`)

func TestLoadEngineSettings_ValidConfig(t *testing.T) {
	c := NewConfig()

	err := yaml.Unmarshal(validMockConfigYAML, &c)
	require.NoError(t, err, "Unmarshalling valid YAML should not produce an error")

	err = c.loadEngineSettings(c)
	assert.NoError(t, err, "loadEngineSettings should not return an error with valid config")
	assert.NotNil(t, c.EngineAPI, "EngineAPI should not be nil after loading settings")
}

func TestLoadEngineSettings_InvalidType(t *testing.T) {
	c := NewConfig()

	err := yaml.Unmarshal(invalidTypeMockConfigYAML, &c)
	require.NoError(t, err, "Unmarshalling invalid type YAML should not produce an error")

	err = c.loadEngineSettings(c)
	assert.Error(t, err, "loadEngineSettings should return an error if 'engine' type is not string")
}

func TestLoadEngineSettings_MalformedYAML(t *testing.T) {
	c := NewConfig()

	err := yaml.Unmarshal(malformedMockConfigYAML, &c)
	assert.Error(t, err, "Unmarshalling malformed YAML should produce an error")
}

func TestLoadEngineURI_ValidURI(t *testing.T) {
	c := NewConfig()

	err := yaml.Unmarshal(validMockConfigYAML, &c)
	require.NoError(t, err, "Unmarshalling valid YAML should not produce an error")

	_ = c.loadEngineSettings(c)

	assert.Equal(t, "http", c.EngineAPI.Scheme, "Scheme should be 'http'")
	assert.Equal(t, "username", c.EngineAPI.Username, "Username should be 'username'")
	assert.Equal(t, "password", c.EngineAPI.Password, "Password should be 'password'")
	assert.Equal(t, "127.0.0.1", c.EngineAPI.Host, "Host should be 'hostname'")
	assert.Equal(t, "80", c.EngineAPI.Port, "Port should be 'port'")
	assert.Equal(t, "path", c.EngineAPI.Path, "Path should be 'path'")
	assert.Equal(t, "option1=value1", c.EngineAPI.Options, "Options should be 'option1=value1'")
}

func TestLoadEngineURI_InvalidURI(t *testing.T) {
	c := NewConfig()

	// Set 'engine' option to an invalid URI
	c.Options["engine"] = "http:://invalid-uri"

	err := c.loadEngineSettings(c)
	assert.Error(t, err, "loadEngineSettings should return an error for invalid URI")
}

func TestLoadEngineURI_MissingScheme(t *testing.T) {
	c := NewConfig()

	// Set 'engine' option to a URI missing a scheme
	c.Options["engine"] = "username:password@hostname:port/path?option1=value1"

	err := c.loadEngineSettings(c)
	assert.Error(t, err, "loadEngineSettings should return an error for missing scheme in URI")
}
func TestLoadEngineEnvSettings_ValidEnvSettings(t *testing.T) {
	c := NewConfig()

	// Set the required environment variables
	_ = os.Setenv(engineHost, "127.0.0.1")
	_ = os.Setenv(engineUser, "username")
	_ = os.Setenv(enginePass, "password")
	_ = os.Setenv(engineScheme, "http")
	_ = os.Setenv(enginePort, "80")
	_ = os.Setenv(enginePath, "path")

	err := c.LoadEngineEnvSettings()
	assert.NoError(t, err, "LoadEngineEnvSettings should not return an error with valid environment settings")
	assert.NotNil(t, c.EngineAPI, "EngineAPI should not be nil after loading environment settings")

	// Verify the loaded EngineAPI values
	assert.Equal(t, "http", c.EngineAPI.Scheme, "Scheme should be 'http'")
	assert.Equal(t, "username", c.EngineAPI.Username, "Username should be 'username'")
	assert.Equal(t, "password", c.EngineAPI.Password, "Password should be 'password'")
	assert.Equal(t, "127.0.0.1", c.EngineAPI.Host, "Host should be '127.0.0.1'")
	assert.Equal(t, "80", c.EngineAPI.Port, "Port should be '80'")
	assert.Equal(t, "path", c.EngineAPI.Path, "Path should be 'path'")
}

func TestLoadEngineEnvSettings_MissingEnvSettings(t *testing.T) {
	c := NewConfig()

	// Unset the required environment variables
	_ = os.Unsetenv(engineHost)
	_ = os.Unsetenv(engineUser)
	_ = os.Unsetenv(enginePass)
	_ = os.Unsetenv(engineScheme)
	_ = os.Unsetenv(enginePort)
	_ = os.Unsetenv(enginePath)

	err := c.LoadEngineEnvSettings()
	_ = c.loadEngineURI(c.EngineAPI.URL)
	assert.Nil(t, err, "LoadEngineEnvSettings shouldn't return an error since default values are in place")
	assert.NotEmpty(t, c.EngineAPI, "EngineAPI should be properly populated")
}

// A password without a user name, or credentials with characters a URL
// reserves, give a usable engine URL.
func TestLoadEngineEnvSettings_Credentials(t *testing.T) {
	for _, tc := range []struct{ user, pass, want string }{
		{"", "secret", "http://:secret@localhost:4000"},
		{"amass", "p@ss/word", "http://amass:p%40ss%2Fword@localhost:4000"},
		{"amass", "", "http://amass@localhost:4000"},
	} {
		for _, name := range []string{engineHost, engineScheme, enginePort, enginePath} {
			_ = os.Unsetenv(name)
		}
		t.Setenv(engineUser, tc.user)
		t.Setenv(enginePass, tc.pass)

		c := NewConfig()
		assert.NoError(t, c.LoadEngineEnvSettings(), "the engine settings should load")
		assert.Equal(t, tc.want, c.EngineAPI.URL, "the engine URL should carry the credentials escaped")

		_, _, ok := EngineCredentials()
		assert.Equal(t, tc.user != "" && tc.pass != "", ok, "credentials need both a user name and a password")
	}
}

// The engine serves HTTPS when it is given both a certificate and a key;
// one without the other is a mistake the engine reports.
func TestEngineTLSFiles(t *testing.T) {
	for _, tc := range []struct {
		name, cert, key string
		ok, bad         bool
	}{
		{"neither", "", "", false, false},
		{"both", "/etc/amass/engine.pem", "/etc/amass/engine.key", true, false},
		{"a certificate with no key", "/etc/amass/engine.pem", "", false, true},
		{"a key with no certificate", " ", "/etc/amass/engine.key", false, true},
	} {
		t.Setenv("AMASS_ENGINE_TLS_CERT", tc.cert)
		t.Setenv("AMASS_ENGINE_TLS_KEY", tc.key)
		cert, key, ok, err := EngineTLSFiles()
		if ok != tc.ok || (err != nil) != tc.bad || (ok && (cert != tc.cert || key != tc.key)) {
			t.Errorf("%s: %q %q %t %v", tc.name, cert, key, ok, err)
		}
	}
}

// Plain HTTP between hosts is allowed only by a value that says so, and a
// host is this host only by a loopback name or address.
func TestEnginePlainHTTP(t *testing.T) {
	for value, want := range map[string]bool{"": false, "true": true, "1": true, "false": false, "0": false,
		"yes please": false} {
		t.Setenv("AMASS_ENGINE_ALLOW_HTTP", value)
		if got := EnginePlainHTTPAllowed(); got != want {
			t.Errorf("AMASS_ENGINE_ALLOW_HTTP=%q allows plain HTTP = %t, want %t", value, got, want)
		}
	}
	for host, want := range map[string]bool{"localhost": true, "LOCALHOST": true, "127.0.0.1": true, "::1": true,
		"[::1]": true, "::ffff:127.0.0.1": true, "engine": false, "engine.example.com": false,
		"192.0.2.10": false, "": false} {
		if got := LoopbackHost(host); got != want {
			t.Errorf("LoopbackHost(%q) = %t, want %t", host, got, want)
		}
	}
}
