// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0
package mcp

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/confighelp"
	"github.com/owasp-amass/amass/v5/resources"
	oam "github.com/owasp-amass/open-asset-model"
)

// The Settings page builds configuration files. The draft is the page's: the
// server changes settings in its text, says what it holds and whether Amass
// accepts it, and keeps nothing until the operator saves it. A password in a
// file is never sent to the page, and is put back when the file is saved.

const maxConfigDraft = 1 << 20

func (v *VizLinks) setConfigFile(path string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.configFile = path
}

func (v *VizLinks) configFiles() confighelp.Files {
	v.mu.Lock()
	defer v.mu.Unlock()
	return confighelp.Files{Current: v.configFile}
}

// webForm is the form with what its controls choose from.
type webForm struct {
	*confighelp.Form
	// AssetTypes are the types a rule goes from and to.
	AssetTypes []string          `json:"asset_types"`
	Examples   []webConfigSample `json:"examples"`
}

// webConfigSample is an example a new file can start from.
type webConfigSample struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	About string `json:"about"`
}

// webConfigTemplate is the whole configuration, every setting explained.
const webConfigTemplate = "config.yaml"

func webConfigForm() (webForm, error) {
	form, err := confighelp.LoadForm()
	if err != nil {
		return webForm{}, err
	}
	out := webForm{Form: form, Examples: []webConfigSample{{Name: webConfigTemplate, Title: "Every setting, explained",
		About: "The configuration Amass ships with: all settings as comments, ready to be turned on."}}}
	for _, t := range oam.AssetList {
		out.AssetTypes = append(out.AssetTypes, string(t))
	}
	slices.Sort(out.AssetTypes)

	names, err := resources.Examples()
	if err != nil {
		return webForm{}, err
	}
	for _, name := range names {
		raw, err := resources.GetResourceFileData("examples/" + name)
		if err != nil {
			return webForm{}, err
		}
		title, about := exampleHeading(string(raw))
		out.Examples = append(out.Examples, webConfigSample{Name: name, Title: title, About: about})
	}
	return out, nil
}

// exampleHeading is an example's title and its first paragraph, from the
// comment it begins with.
func exampleHeading(content string) (title, about string) {
	var words []string
	for _, line := range strings.Split(content, "\n") {
		text, comment := strings.CutPrefix(line, "#")
		text = strings.TrimSpace(text)
		switch {
		case !comment || (text == "" && len(words) > 0):
			return title, strings.Join(words, " ")
		case title == "":
			title = text
		case text != "":
			words = append(words, text)
		}
	}
	return title, strings.Join(words, " ")
}

type webConfigList struct {
	Files []confighelp.File `json:"files"`
	// CanSave is whether the link and the folder let a file be saved, and
	// Reason why not.
	CanSave bool   `json:"can_save"`
	Reason  string `json:"reason,omitempty"`
}

func (v *VizLinks) webConfigFiles(l vizLink) (webConfigList, error) {
	files := v.configFiles()
	list, err := files.List()
	if err != nil {
		return webConfigList{}, err
	}
	out := webConfigList{Files: list}
	switch access := v.webAccess(l); {
	case !access.Operator:
		out.Reason = "This link only reads, so a file can be downloaded but not saved here."
	case files.Current == "":
		out.Reason = "This server was started without a configuration file, so files can only be downloaded."
	case !files.Writable():
		out.Reason = "Amass cannot write to its configuration folder, so files can only be downloaded. With " +
			"Compose, get the current amass-docker-compose and start the stack again."
	default:
		out.CanSave = true
	}
	return out, nil
}

// webConfig opens a saved configuration, or an example.
func (v *VizLinks) webConfig(name, example string) (confighelp.Draft, error) {
	files := v.configFiles()
	if example != "" {
		path := "examples/" + example
		if example == webConfigTemplate {
			path = example
		} else if names, err := resources.Examples(); err != nil || !slices.Contains(names, example) {
			return confighelp.Draft{}, fmt.Errorf("there is no example %q", example)
		}
		raw, err := resources.GetResourceFileData(path)
		if err != nil {
			return confighelp.Draft{}, err
		}
		return files.Draft("", string(raw)), nil
	}

	if name == "" {
		name = files.InUse()
	}
	content, version, err := files.Read(name)
	if err != nil {
		return confighelp.Draft{}, err
	}
	safe, err := confighelp.RedactSecrets(content)
	if err != nil {
		// not shown: what cannot be read may hold a password
		return confighelp.Draft{}, fmt.Errorf("%s cannot be read as settings: %w", name, err)
	}
	d := files.Draft(name, safe)
	d.Name, d.Version = name, version
	return d, nil
}

// serveConfigEdit makes changes to a draft's text and says what it holds
// then: {"name", "content", "edits": [{"path", "value"}]}.
func (v *VizLinks) serveConfigEdit(w http.ResponseWriter, r *http.Request) {
	if !jsonPost(w, r) {
		return
	}
	var req struct {
		Name    string            `json:"name"`
		Content string            `json:"content"`
		Edits   []confighelp.Edit `json:"edits"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxConfigDraft)).Decode(&req); err != nil {
		writeExploreError(w, http.StatusBadRequest, fmt.Errorf("the draft could not be read: %w", err))
		return
	}
	content, err := confighelp.ApplyEdits(req.Content, req.Edits)
	if err != nil {
		writeExploreError(w, http.StatusUnprocessableEntity, err)
		return
	}
	_ = json.NewEncoder(w).Encode(v.configFiles().Draft(req.Name, content))
}

// configSaveAnswer is the question saving asks, or the file saved.
type configSaveAnswer struct {
	Question string `json:"question,omitempty"`
	// Changes are the lines saving changes, with those around them.
	Changes string            `json:"changes,omitempty"`
	Confirm string            `json:"confirm,omitempty"`
	Saved   *confighelp.Draft `json:"saved,omitempty"`
}

// serveConfigSave saves a draft under a name: {"name", "from", "content",
// "version", "confirm"}. from is the file the draft was opened from, whose
// hidden passwords are put back; version is what the file named was, empty
// for a new one. Without the confirmation it answers with the question.
func (v *VizLinks) serveConfigSave(w http.ResponseWriter, r *http.Request, l vizLink) {
	if !jsonPost(w, r) {
		return
	}
	if a := v.webAccess(l); !a.Operator {
		writeExploreError(w, http.StatusForbidden, errors.New(a.Reason))
		return
	}
	var req struct{ Name, From, Content, Version, Confirm string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxConfigDraft)).Decode(&req); err != nil {
		writeExploreError(w, http.StatusBadRequest, fmt.Errorf("the draft could not be read: %w", err))
		return
	}
	ans, err := v.saveConfig(req.Name, req.From, req.Content, req.Version, req.Confirm)
	if err != nil {
		writeExploreError(w, http.StatusUnprocessableEntity, err)
		return
	}
	_ = json.NewEncoder(w).Encode(ans)
}

func (v *VizLinks) saveConfig(name, from, draft, version, confirm string) (configSaveAnswer, error) {
	files := v.configFiles()
	if _, err := files.Path(name); err != nil {
		return configSaveAnswer{}, err
	}
	opened := ""
	if from != "" {
		var err error
		if opened, _, err = files.Read(from); err != nil {
			return configSaveAnswer{}, err
		}
	}
	content, err := confighelp.RestoreSecrets(draft, opened)
	if err != nil {
		return configSaveAnswer{}, err
	}
	path, _ := files.Path(name)
	if err := (confighelp.ProposedEdit{Content: content, Path: path}).Validate(); err != nil {
		return configSaveAnswer{}, err
	}

	was, at := "", ""
	question := fmt.Sprintf("Save %s as a new file?", name)
	if version != "" {
		if was, at, err = files.Read(name); err != nil {
			return configSaveAnswer{}, err
		}
		if at != version {
			return configSaveAnswer{}, confighelp.ErrChanged
		}
		question = fmt.Sprintf("Save the changes to %s?", name)
		if name == files.InUse() {
			question += " It is the file in use: the next enumeration takes them."
		}
	} else if _, _, err := files.Read(name); err == nil {
		return configSaveAnswer{}, fmt.Errorf("there is a file %s already; choose another name, or open it and "+
			"change it", name)
	}

	// what was shown is what is saved: the confirmation is of these very
	// texts, a password in them included
	sum := sha256.Sum256([]byte(name + "\x00" + at + "\x00" + content))
	digest := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(confirm), []byte(digest)) != 1 {
		safe, err := confighelp.RedactSecrets(was)
		if err != nil {
			safe = ""
		}
		shown, err := confighelp.RedactSecrets(content)
		if err != nil {
			return configSaveAnswer{}, err
		}
		out := configSaveAnswer{Question: question, Confirm: digest}
		if version != "" {
			if out.Changes = confighelp.Excerpt(confighelp.Diff(safe, shown)); out.Changes == "" {
				return configSaveAnswer{}, errors.New("nothing has changed since it was last saved")
			}
		}
		return out, nil
	}

	if err := files.Save(name, content, at); err != nil {
		return configSaveAnswer{}, err
	}
	saved, err := v.webConfig(name, "")
	return configSaveAnswer{Saved: &saved}, err
}
