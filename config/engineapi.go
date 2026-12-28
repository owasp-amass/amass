// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// EngAPI structure holds various components necessary for establishing a connection with an Engine API.
// It includes fields for the scheme (http or https), the full API URL, authentication credentials (username, password),
// host and port information, the specific path (name) of the API, and any extra options that may be used during the connection.
type EngAPI struct {
	Scheme   string // Engine API scheme (http, https)
	URL      string // Full URI to the Engine API
	Username string // Username for authentication
	Password string // Password for authentication
	Host     string // Host of the Engine API
	Port     string // Port of the Engine API
	Path     string // Name of the Engine API
	Options  string // Extra options used while connecting to the Engine API
}

const (
	engineUser   = "AMASS_ENGINE_USER"
	enginePass   = "AMASS_ENGINE_PASSWORD"
	engineHost   = "AMASS_ENGINE_HOST"
	enginePort   = "AMASS_ENGINE_PORT"
	enginePath   = "AMASS_ENGINE_PATH"
	engineScheme = "AMASS_ENGINE_SCHEME"

	engineTLSCert   = "AMASS_ENGINE_TLS_CERT"
	engineTLSKey    = "AMASS_ENGINE_TLS_KEY"
	engineTLSCA     = "AMASS_ENGINE_TLS_CA"
	engineAllowHTTP = "AMASS_ENGINE_ALLOW_HTTP"
)

// loadEngineSettings is responsible for extracting the "engine" URL from the application's configuration
// and initializing the EngAPI structure. It performs several checks such as ensuring the configuration options
// are initialized and the "engine" key is present and of type string. If any of these checks fail, an error is returned.
func (c *Config) loadEngineSettings(cfg *Config) error {
	// Check if configuration options are initialized; if not, return an error.
	if c.Options == nil {
		return fmt.Errorf("config options are not initialized")
	}
	// Attempt to retrieve the "engine" value from the configuration options.
	apiURIInterface, ok := c.Options["engine"]
	if !ok {
		return c.LoadEngineEnvSettings()
	}
	// Assert that the "engine" option is of type string; if not, return an error specifying the incorrect type received.
	apiURI, ok := apiURIInterface.(string)
	if !ok {
		return fmt.Errorf("expected 'engine' to be a string, got %T", apiURIInterface)
	}
	// Load the Engine API URI information into the EngAPI structure.
	// If there's an error during this process, it's returned to the calling function.
	if err := c.loadEngineURI(apiURI); err != nil {
		return err
	}
	return nil
}

// EngineCredentials returns the user name and password the Engine API
// requires of its clients, from AMASS_ENGINE_USER and AMASS_ENGINE_PASSWORD,
// and whether both are set. The engine reads them to decide which clients it
// answers, and a client sends them when its engine URL carries none.
func EngineCredentials() (user, password string, ok bool) {
	user, password = os.Getenv(engineUser), os.Getenv(enginePass)
	return user, password, user != "" && password != ""
}

// The Engine API's password is sent with every request (HTTP Basic), so
// between hosts it needs an encrypted connection. The engine speaks HTTPS
// when it is given a certificate, and without one neither side sends or
// accepts the credentials over plain HTTP beyond the engine's own host,
// unless AMASS_ENGINE_ALLOW_HTTP says the network between them is private
// (a container network, a tunnel).

// EngineTLSFiles returns the PEM files of the certificate and private key
// the Engine API serves HTTPS with, from AMASS_ENGINE_TLS_CERT and
// AMASS_ENGINE_TLS_KEY, and whether HTTPS is asked for. One without the
// other is an error.
func EngineTLSFiles() (cert, key string, ok bool, err error) {
	cert, key = strings.TrimSpace(os.Getenv(engineTLSCert)), strings.TrimSpace(os.Getenv(engineTLSKey))
	switch {
	case cert == "" && key == "":
		return "", "", false, nil
	case cert == "" || key == "":
		return "", "", false, fmt.Errorf("%s and %s must be set together", engineTLSCert, engineTLSKey)
	}
	return cert, key, true, nil
}

// EngineTrustedCA returns the PEM file of the certificate authority, or of
// the engine's own certificate, that a client trusts for the Engine API
// besides the system's authorities, from AMASS_ENGINE_TLS_CA, or "".
func EngineTrustedCA() string {
	return strings.TrimSpace(os.Getenv(engineTLSCA))
}

// EnginePlainHTTPAllowed reports whether AMASS_ENGINE_ALLOW_HTTP lets the
// Engine API's credentials cross between hosts over plain HTTP.
func EnginePlainHTTPAllowed() bool {
	allowed, err := strconv.ParseBool(strings.TrimSpace(os.Getenv(engineAllowHTTP)))
	return err == nil && allowed
}

// EngineScheme is the scheme the Engine API is reached by when no URL
// says: https where this environment gives the engine a certificate
// (EngineTLSFiles) or AMASS_ENGINE_SCHEME asks for it, and otherwise http.
func EngineScheme() string {
	if _, _, encrypted, _ := EngineTLSFiles(); encrypted ||
		strings.EqualFold(strings.TrimSpace(os.Getenv(engineScheme)), "https") {
		return "https"
	}
	return "http"
}

// DefaultEngineURL is the Engine API of an engine on this host.
func DefaultEngineURL() string {
	return EngineScheme() + "://127.0.0.1:4000"
}

// LoopbackHost reports whether a URL's host is this host: localhost or a
// loopback address. Any other name may be another host, whatever it
// resolves to.
func LoopbackHost(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

// LoadEngineEnvSettings initializes the EngAPI structure with the Environment variables.
func (c *Config) LoadEngineEnvSettings() error {
	// an engine given a certificate in this environment speaks HTTPS
	eng := &EngAPI{Host: "localhost", Scheme: EngineScheme(), Port: "4000"}
	if h, set := os.LookupEnv(engineHost); set {
		eng.Host = h
	}
	if s, set := os.LookupEnv(engineScheme); set && strings.TrimSpace(s) != "" {
		eng.Scheme = s
	}
	if p, set := os.LookupEnv(enginePort); set {
		eng.Port = p
	}
	if p, set := os.LookupEnv(enginePath); set {
		eng.Path = p
	}
	eng.Username, eng.Password = os.Getenv(engineUser), os.Getenv(enginePass)

	// the URL carries the credentials escaped, whatever characters they hold
	u := url.URL{Scheme: eng.Scheme, Host: eng.Host + ":" + eng.Port}
	switch {
	case eng.Username != "" && eng.Password != "":
		u.User = url.UserPassword(eng.Username, eng.Password)
	case eng.Username != "":
		u.User = url.User(eng.Username)
	case eng.Password != "":
		u.User = url.UserPassword("", eng.Password)
	}
	eng.URL = u.String()

	c.EngineAPI = eng
	return nil
}

// loadEngineURI takes the Engine API's URI as a string, parses it, and populates the EngAPI structure with the URI's components.
// It performs validations to ensure the URI contains a valid scheme and hostname. If parsing fails or any validation check doesn't pass,
// an error is returned. It also handles extracting authentication information and any additional options provided in the URI query.
func (c *Config) loadEngineURI(apiURI string) error {
	// Parse the raw URI string to a url.URL object. If the URI is malformed, an error is returned.
	u, err := url.Parse(apiURI)
	if err != nil {
		return err
	}
	// Check for valid scheme
	if u.Scheme == "" {
		return fmt.Errorf("missing scheme in database URI")
	}
	// Check for reachable hostname
	if u.Hostname() == "" {
		return fmt.Errorf("missing hostname in database URI")
	}
	// If the path is present in the URI and is more than just a "/", it's trimmed and used.
	// If the path is empty or just a "/", it defaults to an empty string.
	apiURIPath := ""
	// Only get the api file path name if it's not empty or a single slash
	if u.Path != "" && u.Path != "/" {
		apiURIPath = strings.TrimPrefix(u.Path, "/")
	}
	// Initialize a new EngAPI object with data from the parsed URI.
	api := &EngAPI{
		URL:      apiURI,
		Scheme:   u.Scheme,
		Username: u.User.Username(),
		Path:     apiURIPath,
		Host:     u.Hostname(), // Hostname without port
		Port:     u.Port(),     // Get port
	}
	// If a password is set in the URI, it's extracted and stored in the EngAPI object.
	password, isSet := u.User.Password()
	if isSet {
		api.Password = password
	}
	// If there are query parameters present in the URI, they are parsed and encoded as a string,
	// then stored in the EngAPI object's Options field. If parsing fails, an error is returned.
	if u.RawQuery != "" {
		queryParams, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return fmt.Errorf("unable to parse engine API URI query parameters: %v", err)
		}
		api.Options = queryParams.Encode() // Encode url.Values to a string
	}
	// The Config's EngineAPI field is set to the newly created EngAPI object.
	c.EngineAPI = api
	return nil
}
