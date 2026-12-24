// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"gopkg.in/yaml.v3"
)

const (
	outputDirName  = "amass"
	defaultCfgFile = "config.yaml"
	cfgEnvironVar  = "AMASS_CONFIG"
	systemCfgDir   = "/etc"
)

// Updater allows an object to implement a method that updates a configuration.
type Updater interface {
	OverrideConfig(*Config) error
}

// Config passes along Amass configuration settings and options.
type Config struct {
	sync.Mutex `yaml:"-" json:"-"`

	// A Universally Unique Identifier (UUID) for the enumeration
	UUID uuid.UUID `yaml:"-" json:"-"`

	// The pseudo-random number generator
	Rand *rand.Rand `yaml:"-" json:"-"`

	// Logger for error messages
	Log *log.Logger `yaml:"-" json:"-"`

	// The date/time that discoveries must be active since to be included in the findings
	CollectionStartTime time.Time `yaml:"-" json:"-"`

	// Seed struct that contains the provided names and CIDRs
	Seed *Scope `yaml:"seed,omitempty" json:"seed,omitempty"`

	// Scope struct that contains ASN, CIDR, Domain, IP, and ports in scope
	Scope *Scope `yaml:"scope,omitempty" json:"scope,omitempty"`

	// Options: the database, engine, resolvers, AI settings and the like
	Options map[string]interface{} `yaml:"options,omitempty" json:"options,omitempty"`

	// Optional inference and classifier configuration, read from options.ai;
	// never enables AI by itself.
	AI *AISettings `yaml:"-" json:"-"`

	// The global transformation settings
	DefaultTransformations *Transformation `yaml:"-" json:"default_transformation,omitempty"`

	// Filepath of the configuration file. It is needed as a seed incase of relative paths in the config.
	Filepath string `yaml:"-" json:"-"`

	// Alternative directory for scripts provided by the user
	ScriptsDirectory string `yaml:"-" json:"-"`

	// The directory that stores the bolt db and other files created
	Dir string `yaml:"-" json:"-"`

	// The graph databases used by the system / enumerations
	GraphDBs []*Database `yaml:"-" json:"database,omitempty"`

	// The list of words to use when generating names
	Wordlist []string `yaml:"-" json:"wordlist,omitempty"`

	// OrganizationAliases are the curated organization aliases read from the
	// file options.organization_aliases names (loadAliasSettings).
	OrganizationAliases []graph.OrganizationAlias `yaml:"-" json:"organization_aliases,omitempty"`

	// Will the enumeration including brute forcing techniques
	BruteForcing bool `yaml:"-" json:"brute_force,omitempty"`

	// Will recursive brute forcing be performed?
	Recursive bool `yaml:"-" json:"recursive,omitempty"`

	// Minimum number of subdomain discoveries before performing recursive brute forcing
	MinForRecursive int `yaml:"-" json:"min_for_recursive,omitempty"`

	// Maximum depth for bruteforcing
	MaxDepth int `yaml:"-" json:"max_depth,omitempty"`

	// Will discovered subdomain name alterations be generated?
	Alterations    bool     `yaml:"-" json:"alterations,omitempty"`
	FlipWords      bool     `yaml:"-" json:"flip_words,omitempty"`
	FlipNumbers    bool     `yaml:"-" json:"flip_numbers,omitempty"`
	AddWords       bool     `yaml:"-" json:"add_words,omitempty"`
	AddNumbers     bool     `yaml:"-" json:"add_numbers,omitempty"`
	MinForWordFlip int      `yaml:"-" json:"min_for_word_flip,omitempty"`
	EditDistance   int      `yaml:"-" json:"edit_distance,omitempty"`
	AltWordlist    []string `yaml:"-" json:"alt_worldlist,omitempty"`

	// Only access the data sources for names and return results?
	Passive bool `yaml:"-" json:"passive,omitempty"`

	// Determines if zone transfers will be attempted
	Active bool `yaml:"active,omitempty" json:"active,omitempty"`

	// BackgroundHold is options.background_hold, nil when not set
	// (BackgroundHoldDuration).
	BackgroundHold *time.Duration `yaml:"-" json:"background_hold,omitempty"`

	// DocumentReads is options.document_reads, nil when not set
	// (DocumentReadLimit).
	DocumentReads *int `yaml:"-" json:"document_reads,omitempty"`

	// Examine is options.examine, nil when not set (ExamineLimits).
	Examine *ExamineSettings `yaml:"-" json:"examine,omitempty"`

	// Expansion is options.expansion, nil when not set (ExpansionLimits).
	Expansion *ExpansionSettings `yaml:"-" json:"expansion,omitempty"`

	// EvidenceAge is options.evidence_age, nil when not set (EvidenceAging).
	EvidenceAge *EvidenceAgeSettings `yaml:"-" json:"evidence_age,omitempty"`

	// Sweep is options.sweep_probes, options.sweep_first_ports and
	// options.sweep_first_pace_ms, nil when none is set (SweepProbes,
	// SweepFirstPorts, SweepFirstPace).
	Sweep *SweepSettings `yaml:"-" json:"sweep,omitempty"`

	// CROWler is options.crowler, the heavier web crawler, nil when not
	// set. A section that cannot be used carries its Problem.
	CROWler *CROWlerSettings `yaml:"-" json:"crowler,omitempty"`

	blacklistLock sync.Mutex `yaml:"-" json:"-"`

	// A list of data sources that should not be utilized
	SourceFilter struct {
		Include bool     `yaml:"-" json:"-"` // true = include, false = exclude
		Sources []string `yaml:"-" json:"-"`
	} `yaml:"-" json:"-"`

	// Type of DNS records to query for
	RecordTypes []string `yaml:"-" json:"record_types,omitempty"`

	// Resolver settings: the queries go to the untrusted resolvers when there
	// are any, and otherwise to the trusted ones; the first trusted resolver
	// tests for DNS wildcards. Without either, the engine's default resolvers
	// are used. The engine sets the rate limit for each resolver.
	Resolvers        []string `yaml:"-" json:"resolvers"`
	TrustedResolvers []string `yaml:"-" json:"trusted_resolvers,omitempty"`

	// The network interface the enumeration's traffic leaves through: an
	// interface name, such as eth0, or one of the engine host's IP addresses.
	// The engine resolves it, and without it the engine's own setting applies.
	Interface string `yaml:"-" json:"interface,omitempty"`

	// The route the enumeration's active traffic (probes, banners,
	// certificates, zone transfers) takes: an interface, or a proxy URL
	// (socks5h://, socks5:// or http:// for CONNECT), such as Tor's. A proxy
	// carries TCP only, so active UDP leaves from the UDP route's interface
	// when one is set and is not sent otherwise. Without them, the engine's
	// own settings apply.
	ActiveRoute    string `yaml:"-" json:"active_route,omitempty"`
	ActiveUDPRoute string `yaml:"-" json:"active_udp_route,omitempty"`

	// Option for verbose logging and output
	Verbose bool `yaml:"-" json:"verbose,omitempty"`

	// Names provided to seed the enumeration
	ProvidedNames []string `yaml:"-" json:"provided_names,omitempty"`

	// The regular expressions for the root domains added to the enumeration
	regexps map[string]*regexp.Regexp `yaml:"-" json:"-"`

	// Mode should be determined based on scripts utilized
	Mode string `yaml:"-" json:"mode,omitempty"`

	// The data source configurations
	DataSrcConfigs *DataSourceConfig `yaml:"-" json:"datasource_config"`

	// The Transformations map will contain incoming assets, and what handlers should be called.
	Transformations map[string]*Transformation `yaml:"transformations" json:"transformations"`

	// The engine APIURI configuration
	EngineAPI *EngAPI `yaml:"-" json:"-"`

	// Map to track 'From' types that have a 'none' transformation, indicating no processing should occur.
	fromWithNone map[string]bool

	// Map to track 'From' types that have at least one valid transformation defined.
	fromWithValid map[string]bool
}

// Scope represents the configuration for the enumeration scope.
type Scope struct {
	// The root domain names that the enumeration will target
	Domains []string `yaml:"domains,omitempty" json:"domains,omitempty"`

	// IP Net.IP
	Addresses []net.IP `yaml:"-" json:"ips,omitempty"`

	// The IP addresses specified as in scope
	IP []string `yaml:"ips,omitempty" json:"-"`

	// ASNs specified as in scope
	ASNs []int `yaml:"asns,omitempty" json:"asns,omitempty"`

	// Organizations (corporations) in scope: the companies discovered
	// assets must be attributable to. In the seed, a starting point the
	// engine resolves to the company's domains, networks and systems.
	Organizations []string `yaml:"organizations,omitempty" json:"organizations,omitempty"`

	// Phones are phone numbers that seed the enumeration: starting points the
	// engine resolves to the organizations tied to the number and their
	// domains. Only meaningful in the seed; a number pivots to organizations,
	// it does not bound the scope.
	Phones []string `yaml:"phones,omitempty" json:"phones,omitempty"`

	// StreetAddresses are street addresses that seed the enumeration: starting
	// points the engine resolves to the organizations at the address and their
	// domains. Only meaningful in the seed; a shared or registered-agent
	// address is held for review rather than enumerated.
	StreetAddresses []string `yaml:"street_addresses,omitempty" json:"street_addresses,omitempty"`

	// CIDR IPNET
	CIDRs []*net.IPNet `yaml:"-" json:"cidrs,omitempty"`

	// CIDR in scope
	CIDRStrings []string `yaml:"cidrs,omitempty" json:"-"`

	// Ports as an interface to parse and  for ranges, it is stored as an interface for easy casting
	PortsRaw []interface{} `yaml:"ports,omitempty" json:"-"`

	// The ports checked for certificates
	Ports []int `yaml:"-" json:"ports,omitempty"`

	// A blacklist of subdomain names that will not be investigated
	Blacklist []string `yaml:"blacklist,omitempty" json:"blacklist,omitempty"`

	// Names are known DNS names (leads) that seed the enumeration: usually
	// subdomains of an in-scope root, supplied from other tooling or past
	// knowledge so the enumeration does not overlook them. Only meaningful
	// in the seed section; they are folded into the provided names the run
	// starts from, so they do not transfer as part of the scope.
	Names []string `yaml:"names,omitempty" json:"-"`

	// NamesFile is a file of seed DNS names, one per line. Only meaningful
	// in the seed section; its names are loaded into Names.
	NamesFile string `yaml:"names_file,omitempty" json:"-"`
}

// DefaultPorts are the ports active enumeration probes when the
// configuration lists none: every port the SSH, greeting (mail, file, news,
// Telnet, MySQL, VNC), hello (LDAP, SMB, MS-SQL, RDP) and HTTP probes know a
// protocol for. The web ports
// after the common ones are administration consoles and management or data
// APIs that answer HTTP.
var DefaultPorts = []int{
	21,    // FTP
	22,    // SSH
	23,    // Telnet
	25,    // SMTP
	80,    // HTTP
	110,   // POP3
	119,   // NNTP
	143,   // IMAP
	389,   // LDAP
	443,   // HTTPS
	445,   // SMB
	465,   // SMTP over TLS
	587,   // SMTP submission
	993,   // IMAP over TLS
	995,   // POP3 over TLS
	1433,  // MS-SQL
	2375,  // Docker Engine API (unencrypted)
	2379,  // etcd client API
	3306,  // MySQL
	3389,  // RDP
	5900,  // VNC
	5984,  // CouchDB
	6443,  // Kubernetes API server
	8000,  // HTTP alternate
	8080,  // HTTP alternate
	8443,  // HTTPS alternate
	8500,  // Consul HTTP API
	8888,  // HTTP alternate
	9200,  // Elasticsearch / OpenSearch REST API
	9443,  // web administration consoles
	10000, // Webmin
	10250, // Kubernetes kubelet API
}

// NewConfig returns a default configuration object.
func NewConfig() *Config {
	return &Config{
		UUID:                uuid.New(),
		Rand:                rand.New(rand.NewSource(time.Now().UTC().UnixNano())),
		Log:                 log.New(io.Discard, "", 0),
		CollectionStartTime: time.Now(),
		Seed:                &Scope{},
		Scope:               &Scope{Ports: slices.Clone(DefaultPorts)},
		Options:             make(map[string]interface{}),
		MinForRecursive:     1,
		FlipWords:           true,
		FlipNumbers:         true,
		AddWords:            true,
		AddNumbers:          true,
		MinForWordFlip:      2,
		EditDistance:        1,
		Recursive:           true,
		DataSrcConfigs:      &DataSourceConfig{},
		Transformations:     make(map[string]*Transformation),
		DefaultTransformations: &Transformation{
			TTL:        1440,
			Confidence: 50,
			Priority:   5,
		},
	}
}

// UpdateConfig allows the provided Updater to update the current configuration.
func (c *Config) UpdateConfig(update Updater) error {
	return update.OverrideConfig(c)
}

// CheckSettings runs some sanity checks on the configuration options selected.
func (c *Config) CheckSettings() error {
	var err error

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

	c.Wordlist, err = ExpandMaskWordlist(c.Wordlist)
	if err != nil {
		return err
	}

	c.AltWordlist, err = ExpandMaskWordlist(c.AltWordlist)
	if err != nil {
		return err
	}
	return err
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
func (s *Scope) toCIDRs(strings []string) []*net.IPNet {
	cidrs := make([]*net.IPNet, len(strings))
	for i, str := range strings {
		_, cidr, _ := net.ParseCIDR(str)
		cidrs[i] = cidr
	}
	return cidrs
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

// OutputDirectory returns the file path of the Amass output directory. A suitable
// path provided will be used as the output directory instead.
func OutputDirectory(dir ...string) string {
	if len(dir) > 0 && dir[0] != "" {
		return dir[0]
	}

	if path, err := os.UserConfigDir(); err == nil {
		return filepath.Join(path, outputDirName)
	}

	return ""
}

// JSON returns the JSON encoding of the configuration without escaping HTML characters.
func (c *Config) JSON() ([]byte, error) {
	type Alias Config
	buffer := &bytes.Buffer{}
	encoder := json.NewEncoder(buffer)
	encoder.SetEscapeHTML(false)

	err := encoder.Encode(&struct{ *Alias }{Alias: (*Alias)(c)})
	if err != nil {
		return nil, err
	}

	return buffer.Bytes(), nil
}
