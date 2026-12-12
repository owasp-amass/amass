// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package secrets

// Value is one credential: a source's field in a credential set of the
// store, or else in the environment (EnvPrefix). It returns the value and
// where it came from (the set's name or FromEnvironment), or "" when
// neither has it. store may be nil.
func Value(store *Store, environ []string, set, source, field string) (value, from string, err error) {
	key := SourceKey(source)
	if store != nil {
		values, _, verr := store.Values()
		if verr != nil {
			return "", "", verr
		}
		set = setOrShared(set)
		for name, fields := range values[set] {
			if SourceKey(name) == key && fields[field] != "" {
				return fields[field], set, nil
			}
		}
	}
	if v := envCredentials(environ)[key][field]; v != "" {
		return v, FromEnvironment, nil
	}
	return "", "", nil
}
