// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	oamcontact "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"golang.org/x/time/rate"
)

// crtshOrg is a horizontal-discovery collector: for an in-scope Organization it
// asks crt.sh for the certificates whose subject Organization (O=) is that org,
// and records each as a TLSCertificate tied to the org by a subject contact,
// with its common-name FQDN. Those certificates are the evidence the
// related-domains lens turns into candidate apex domains for review — this
// collector never adds anything to scope itself (ai-design-principles.md,
// principles 10 & 13). Unlike the vertical crt.sh collector (triggered on an
// FQDN to find subdomains), this is triggered on an Organization.
type crtshOrg struct {
	name   string
	log    *slog.Logger
	rlimit *rate.Limiter
	source *et.Source
}

// crtshOrgMaxCerts bounds the certificates stored for one organization, so a
// large or over-broad O= match cannot force unbounded writes.
const crtshOrgMaxCerts = 500

func NewCrtshOrg() et.Plugin {
	return &crtshOrg{
		name:   "crt.sh-Organization",
		rlimit: rate.NewLimiter(rate.Every(2*time.Second), 1),
		source: &et.Source{Name: "crt.sh", Confidence: 100},
	}
}

func (c *crtshOrg) Name() string { return c.name }

func (c *crtshOrg) Start(r et.Registry) error {
	c.log = r.Log().WithGroup("plugin").With("name", c.name)

	if err := r.RegisterHandler(&et.Handler{
		Plugin: c,
		Name:   c.name + "-Handler",
		// GLEIF's fuzzy handler holds Organization position 48 exclusively;
		// this independent enrichment runs in its own stage so the two do not
		// gate each other on the same event (and so registration order can
		// never make either fail to register).
		Position:     49,
		MaxInstances: support.MidHandlerInstances,
		Transforms:   []string{string(oam.TLSCertificate), string(oam.FQDN), string(oam.ContactRecord)},
		EventType:    oam.Organization,
		Callback:     c.check,
	}); err != nil {
		return err
	}

	c.log.Info("Plugin started")
	return nil
}

func (c *crtshOrg) Stop() { c.log.Info("Plugin stopped") }

func (c *crtshOrg) check(e *et.Event) error {
	o, ok := e.Entity.Asset.(*oamorg.Organization)
	if !ok {
		return errors.New("failed to cast the Organization asset")
	}
	// Horizontal discovery only runs when scope expansion is allowed.
	if !e.Session.Config().Widens() || strings.TrimSpace(o.Name) == "" {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(),
		string(oam.Organization), string(oam.TLSCertificate), c.name)
	if err != nil {
		return err
	}
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, c.source, since) {
		return nil
	}

	plugin := slog.Group("plugin", "name", c.name, "handler", c.name+"-Handler")
	body, err := c.query(e, o.Name)
	if err != nil {
		// not marked as checked: the organization is asked about again, later
		// in this session and by the next one
		e.Session.Log().Info("organization certificate search failed", "org", o.Name, "error", err.Error(), plugin)
		support.RetryHandler(e, c.name, c.check)
		return nil
	}
	support.MarkAssetMonitored(e.Session, e.Entity, c.source)

	certs := crtshOrgCerts(body, o.Name)
	names := map[string]bool{}
	for _, ce := range certs {
		names[ce.CommonName] = true
	}
	stored := c.store(e, e.Entity, certs)
	if stored > 0 {
		support.OrgEvidenceStored(e.Session, e.Entity)
	}
	e.Session.Log().Info("organization certificate search answered", "org", o.Name,
		"certificates", len(certs), "names", len(names), "stored", stored, plugin)
	return nil
}

// query asks crt.sh for the unexpired certificates whose subject organization
// is orgName. The search runs over every certificate and can take minutes
// to answer, so it uses the session's client for slow answers
// (support.BulkClient); the general client waits 15 seconds for an answer
// to begin, and gave up before most did. An answer that is not a 200 is an
// error.
func (c *crtshOrg) query(e *et.Event, orgName string) (string, error) {
	_ = support.WaitLimit(e.Session.Ctx(), c.rlimit)
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 4*time.Minute)
	defer cancel()

	resp, err := amasshttp.RequestWebPage(ctx, support.BulkClient(e), &amasshttp.Request{
		URL: "https://crt.sh/?O=" + url.QueryEscape(orgName) + "&output=json&exclude=expired&deduplicate=Y",
	})
	switch {
	case err != nil:
		return "", err
	case resp == nil:
		return "", errors.New("no answer")
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// crtOrgEntry is one crt.sh result from an O= query: the domain is in
// common_name, name_value echoes the matched subject organization, and the
// rest describes the certificate.
type crtOrgEntry struct {
	CommonName   string `json:"common_name"`
	NameValue    string `json:"name_value"`
	SerialNumber string `json:"serial_number"`
	IssuerName   string `json:"issuer_name"`
	NotBefore    string `json:"not_before"`
	NotAfter     string `json:"not_after"`
}

// certificate returns the entry as the certificate to store. crt.sh gives
// the serial number in hexadecimal and its times without a zone (they are
// UTC), and leaves the version out. The Asset Database holds serial numbers
// in decimal, as the certificates read from hosts have them, and refuses a
// certificate without a version: publicly trusted certificates, which are
// what the logs hold, are version 3 (the CA/Browser Forum's Baseline
// Requirements). Without the version every certificate was refused, so this
// collector stored nothing.
func (ce crtOrgEntry) certificate() *oamcert.TLSCertificate {
	serial := ce.SerialNumber
	if n, ok := new(big.Int).SetString(serial, 16); ok {
		serial = n.String()
	}
	return &oamcert.TLSCertificate{
		Version:           "3",
		SerialNumber:      serial,
		SubjectCommonName: ce.CommonName,
		IssuerCommonName:  issuerCommonName(ce.IssuerName),
		NotBefore:         crtshTime(ce.NotBefore),
		NotAfter:          crtshTime(ce.NotAfter),
	}
}

// crtshTime returns a crt.sh time ("2026-01-02T15:04:05", UTC) in the form
// certificates are stored with, or "" when it cannot be read.
func crtshTime(s string) string {
	for _, layout := range []string{"2006-01-02T15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return support.TimeToJSONString(&t)
		}
	}
	return ""
}

// issuerCommonName returns the common name in an issuer's distinguished
// name as crt.sh writes it ("C=US, O=Example Trust, CN=Example CA 1"), or
// "" when it has none. A name with a comma in it is quoted.
func issuerCommonName(dn string) string {
	i := strings.LastIndex(dn, "CN=")
	if i < 0 {
		return ""
	}

	cn := dn[i+len("CN="):]
	if rest, quoted := strings.CutPrefix(cn, `"`); quoted {
		cn, _, _ = strings.Cut(rest, `"`)
	} else {
		cn, _, _ = strings.Cut(cn, ",")
	}
	return strings.TrimSpace(cn)
}

// crtshOrgCerts parses a crt.sh O= JSON response and returns the certificates
// whose matched identity (name_value) confirms the queried organization,
// deduplicated by serial number, each with its common-name domain. It is a pure
// function so the parse is tested against a real saved response.
func crtshOrgCerts(body, org string) []crtOrgEntry {
	var entries []crtOrgEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &entries); err != nil {
		return nil
	}

	orgNorm := strings.ToLower(strings.TrimSpace(org))
	seen := make(map[string]bool)
	var out []crtOrgEntry
	for _, e := range entries {
		cn := strings.ToLower(strings.TrimSpace(amassdns.RemoveAsteriskLabel(e.CommonName)))
		if cn == "" || e.SerialNumber == "" {
			continue
		}
		// crt.sh echoes the matched subject organization in name_value; require
		// it to confirm the org (the O= filter is server-side, this guards it).
		if orgNorm != "" && !strings.Contains(strings.ToLower(e.NameValue), orgNorm) {
			continue
		}
		if seen[e.SerialNumber] {
			continue
		}
		seen[e.SerialNumber] = true
		e.CommonName = cn
		out = append(out, e)
	}
	return out
}

// store records each certificate as a TLSCertificate tied to the organization
// by a subject contact, plus the certificate's common-name FQDN. The
// organization is the triggering entity, so the contact links to it directly.
// It returns how many certificates were stored.
func (c *crtshOrg) store(e *et.Event, orgent *dbt.Entity, certs []crtOrgEntry) int {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 2*time.Minute)
	defer cancel()

	var stored int
	for i, ce := range certs {
		if i >= crtshOrgMaxCerts {
			break
		}

		certent, err := support.CreateAsset(ctx, e.Session, ce.certificate(), c.source)
		if err != nil || certent == nil {
			support.WriteFailed(e.Session, "asset", err)
			continue
		}
		stored++

		crent, err := support.CreateAsset(ctx, e.Session,
			&oamcontact.ContactRecord{DiscoveredAt: "crt.sh O= " + ce.SerialNumber}, c.source)
		if err == nil && crent != nil {
			c.link(ctx, e, certent, crent, "subject_contact")
			c.link(ctx, e, crent, orgent, "organization")
		}

		if fqdn, err := support.CreateAsset(ctx, e.Session, &oamdns.FQDN{Name: ce.CommonName},
			c.source); err == nil && fqdn != nil {
			c.link(ctx, e, certent, fqdn, "common_name")
		}
	}
	return stored
}

func (c *crtshOrg) link(ctx context.Context, e *et.Event, from, to *dbt.Entity, label string) {
	_, _ = support.Relate(ctx, e.Session, from, &oamgen.SimpleRelation{Name: label}, to, c.source)
}
