// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/secrets"
)

func TestSecretsCommands(t *testing.T) {
	db := &secrets.FakeDB{}
	OpenStore = func(_, _ string, key *secrets.Key) (*secrets.Store, func(), error) {
		return secrets.Open(db, key), func() {}, nil
	}

	var keyOut bytes.Buffer
	if err := Run(nil, &keyOut, &bytes.Buffer{}, []string{"new-key"}, nil); err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(keyOut.String())
	env := map[string]string{secrets.KeyEnv: key, "USER": "tester"}
	lookup := func(n string) (string, bool) { v, ok := env[n]; return v, ok }

	run := func(in string, args ...string) (string, error) {
		var out bytes.Buffer
		err := Run(strings.NewReader(in), &out, &bytes.Buffer{}, args, lookup)
		return out.String(), err
	}

	if _, err := run("k1\n", "set", "Shodan", "apikey"); err != nil {
		t.Fatal(err)
	}
	if _, err := run("", "set", "Shodan", "secret"); err == nil {
		t.Fatal("an empty value was stored")
	}
	if _, err := run("p\n", "set", "-dir", "x", "Censys", "password"); err != nil {
		t.Fatal(err)
	}

	out, err := run("", "list")
	if err != nil || !strings.Contains(out, "Shodan") || !strings.Contains(out, "amass secrets (tester)") ||
		strings.Contains(out, "k1") {
		t.Fatalf("list = %q, %v", out, err)
	}

	next, _ := secrets.NewKey()
	if out, err = run(next+"\n", "rotate"); err != nil || !strings.Contains(out, "Rotated 2") {
		t.Fatalf("rotate = %q, %v", out, err)
	}
	if _, err := run(next+"\n", "list"); err != nil {
		t.Fatal(err)
	}
	env[secrets.KeyEnv] = next
	if _, err := run(next+"\n", "rotate"); err == nil {
		t.Fatal("rotated to the current key")
	}

	if out, err = run("", "delete", "Censys"); err != nil || !strings.Contains(out, "Censys/password") {
		t.Fatalf("delete = %q, %v", out, err)
	}
	if _, err := run("", "delete", "Censys"); err == nil {
		t.Fatal("deleted a source with nothing stored")
	}

	// flags may also come before the command, as the Compose service gives them
	if out, err = run("x\n", "-config", "c.yaml", "set", "Netlas", "apikey"); err != nil ||
		!strings.Contains(out, "Netlas/apikey") {
		t.Fatalf("set after flags = %q, %v", out, err)
	}

	// credential sets
	if out, err = run("a\n", "set", "-set", "acme", "Shodan", "apikey"); err != nil ||
		!strings.Contains(out, "acme/Shodan/apikey") {
		t.Fatalf("set in a set = %q, %v", out, err)
	}
	if out, err = run("", "list", "-set", "acme"); err != nil || !strings.Contains(out, "acme") ||
		strings.Contains(out, "Netlas") {
		t.Fatalf("list -set acme = %q, %v", out, err)
	}
	if _, err := run("a\n", "set", "-set", "Acme", "Shodan", "apikey"); err == nil {
		t.Fatal("a set name in capitals was accepted")
	}
	if _, err := run(next+"\n", "rotate", "-set", "acme"); err == nil {
		t.Fatal("rotate took a set")
	}
	if out, err = run("", "delete", "-set", "acme", "Shodan"); err != nil || !strings.Contains(out, "acme/Shodan/apikey") {
		t.Fatalf("delete -set acme = %q, %v", out, err)
	}
	if out, err = run("", "list"); err != nil || !strings.Contains(out, "shared") || strings.Contains(out, "acme") {
		t.Fatalf("list after deleting the set = %q, %v", out, err)
	}

	delete(env, secrets.KeyEnv)
	if _, err := run("", "list"); err == nil || !strings.Contains(err.Error(), secrets.KeyEnv) {
		t.Fatalf("list without a key = %v", err)
	}
	if _, err := run("", "bogus"); err == nil {
		t.Fatal("an unknown command ran")
	}
}

// model-key stores a model's API key under the variable it stands for, in
// the models set, and delete -set models removes it.
func TestSecretsModelKey(t *testing.T) {
	db := &secrets.FakeDB{}
	OpenStore = func(_, _ string, key *secrets.Key) (*secrets.Store, func(), error) {
		return secrets.Open(db, key), func() {}, nil
	}
	var keyOut bytes.Buffer
	if err := Run(nil, &keyOut, &bytes.Buffer{}, []string{"new-key"}, nil); err != nil {
		t.Fatal(err)
	}
	k := strings.TrimSpace(keyOut.String())
	lookup := func(n string) (string, bool) {
		if n == secrets.KeyEnv {
			return k, true
		}
		return "", false
	}
	run := func(in string, args ...string) (string, error) {
		var out bytes.Buffer
		err := Run(strings.NewReader(in), &out, &bytes.Buffer{}, args, lookup)
		return out.String(), err
	}

	for _, bad := range [][]string{{"model-key"}, {"model-key", "lower_case"}, {"model-key", "-set", "acme",
		"EXAMPLE_MODEL_KEY"}} {
		if _, err := run("value\n", bad...); err == nil {
			t.Errorf("%v was taken", bad)
		}
	}
	if _, err := run("\n", "model-key", "EXAMPLE_MODEL_KEY"); err == nil {
		t.Error("an empty key was stored")
	}
	out, err := run("stored-value\n", "model-key", "EXAMPLE_MODEL_KEY")
	if err != nil || !strings.Contains(out, "EXAMPLE_MODEL_KEY") || strings.Contains(out, "stored-value") {
		t.Fatalf("model-key = %q, %v", out, err)
	}

	parsed, err := secrets.ParseKey(k)
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := secrets.Open(db, parsed).ModelKey("EXAMPLE_MODEL_KEY")
	if err != nil || !ok || got != "stored-value" {
		t.Fatalf("stored %q %v %v", got, ok, err)
	}

	out, err = run("", "list")
	if err != nil || !strings.Contains(out, secrets.ModelKeySet) || strings.Contains(out, "stored-value") {
		t.Fatalf("list = %q, %v", out, err)
	}
	if _, err := run("", "delete", "-set", secrets.ModelKeySet, "EXAMPLE_MODEL_KEY"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := secrets.Open(db, parsed).ModelKey("EXAMPLE_MODEL_KEY"); ok {
		t.Error("the model key was not deleted")
	}
}
