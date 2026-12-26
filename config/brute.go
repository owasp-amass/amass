// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/caffix/stringset"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	"github.com/owasp-amass/amass/v5/resources"
)

// shippedWords returns a function that gives the words of a list that comes
// with Amass.
func shippedWords(name string) func() []string {
	return sync.OnceValue(func() []string {
		data, err := resources.GetResourceFileData(name)
		if err != nil {
			panic(name + ": " + err.Error())
		}
		list, err := GetWordList(bytes.NewReader(data))
		if err != nil {
			panic(name + ": " + err.Error())
		}
		return labels(list)
	})
}

var (
	shippedNames       = shippedWords("namelist.txt")
	shippedAlterations = shippedWords("alterations.txt")
)

// BruteWords returns the words brute forcing tries in front of a domain:
// those given, with their masks filled in, or without any the list that comes
// with Amass.
func (c *Config) BruteWords() []string { return wordsOr(c.Wordlist, shippedNames) }

// AlterationWords returns the words name alterations use, as BruteWords does.
func (c *Config) AlterationWords() []string { return wordsOr(c.AltWordlist, shippedAlterations) }

func wordsOr(given []string, shipped func() []string) []string {
	if len(given) == 0 {
		return shipped()
	}
	return labels(ExpandMaskWordlist(given))
}

// labelsRE matches the labels of a name, each with its dot.
var labelsRE = regexp.MustCompile("^" + amassdns.SUBRE + "$")

// labels returns the words that can stand in a DNS name, in lower case and
// each once.
func labels(words []string) []string {
	out := make([]string, 0, len(words))
	seen := make(map[string]bool, len(words))
	for _, word := range words {
		w := strings.Trim(strings.ToLower(strings.TrimSpace(word)), ".")
		if !seen[w] && labelsRE.MatchString(w+".") {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

func (c *Config) loadBruteForceSettings(cfg *Config) error {
	bruteforceRaw, ok := c.Options["bruteforce"]
	if !ok {
		return nil
	}

	bruteforce, ok := bruteforceRaw.(map[string]interface{})
	if !ok {
		return fmt.Errorf("bruteforce is not a map[string]interface{}")
	}

	enabled, ok := bruteforce["enabled"].(bool)
	if !ok {
		return fmt.Errorf("bruteforce enabled is not a bool")
	}

	c.BruteForcing = enabled
	if !c.BruteForcing {
		return nil
	}

	if wordlistPathRaw, ok := bruteforce["wordlists"]; ok {
		wordlistPaths, ok := wordlistPathRaw.([]interface{})
		if !ok {
			return fmt.Errorf("bruteforce wordlist_file is not an array")
		}

		for _, wordlistPathRaw := range wordlistPaths {
			wordlistPath, ok := wordlistPathRaw.(string)
			if !ok {
				return fmt.Errorf("bruteforce wordlist_file item is not a string")
			}

			absPath, err := c.AbsPathFromConfigDir(wordlistPath)
			if err != nil {
				return fmt.Errorf("failed to get absolute path for wordlist file: %w", err)
			}

			wordlist, err := GetListFromFile(absPath)
			if err != nil {
				return fmt.Errorf("unable to load the file in the bruteforce wordlist_file setting: %s: %v", absPath, err)
			}

			c.Wordlist = append(c.Wordlist, wordlist...)
		}
	}

	c.Wordlist = stringset.Deduplicate(c.Wordlist)
	return nil
}

func (c *Config) loadAlterationSettings(cfg *Config) error {
	alterationsRaw, ok := c.Options["alterations"]
	if !ok {
		return nil
	}

	alterations, ok := alterationsRaw.(map[string]interface{})
	if !ok {
		return fmt.Errorf("alterations is not a map[string]interface{}")
	}

	enabled, ok := alterations["enabled"].(bool)
	if !ok {
		return fmt.Errorf("alterations enabled is not a bool")
	}

	c.Alterations = enabled
	if !c.Alterations {
		return nil
	}

	if wordlistPathRaw, ok := alterations["wordlists"]; ok {
		wordlistPaths, ok := wordlistPathRaw.([]interface{})
		if !ok {
			return fmt.Errorf("alterations wordlist_file is not an array")
		}

		for _, wordlistPathRaw := range wordlistPaths {
			wordlistPath, ok := wordlistPathRaw.(string)
			if !ok {
				return fmt.Errorf("alterations wordlist_file item is not a string")
			}

			absPath, err := c.AbsPathFromConfigDir(wordlistPath)
			if err != nil {
				return fmt.Errorf("failed to get absolute path for wordlist file: %w", err)
			}

			wordlist, err := GetListFromFile(absPath)
			if err != nil {
				return fmt.Errorf("unable to load the file in the alterations wordlist_file setting: %s: %v", absPath, err)
			}

			c.AltWordlist = append(c.AltWordlist, wordlist...)
		}
	}

	c.AltWordlist = stringset.Deduplicate(c.AltWordlist)
	return nil
}
