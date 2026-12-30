// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/semantics"
)

// LensEmail asks how well a domain or organization's mail domains are
// protected against spoofing.
const LensEmail = "email"

var emailLens = SubjectLens{
	Name:        LensEmail,
	Command:     "email",
	Description: "Mail security: mail providers, SPF, DMARC and DKIM, and which domains can be spoofed",
	Examples:    []string{"Can <domain> be spoofed in email?", "Who handles <organization>'s mail?"},
	Find: func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
		opts Options) (Report, error) {
		return FindEmailSecurity(ctx, g, schema, root, opts.Limits)
	},
}

// Email finding kinds, most severe first.
const (
	EmailSPFPermissive  = "spf_allows_anyone"
	EmailSPFManyLookups = "spf_too_many_lookups"
	EmailNoSPF          = "no_spf"
	EmailParked         = "unprotected_non_mail_domain"
	EmailNoDMARC        = "no_dmarc"
	EmailDMARCMonitor   = "dmarc_monitor_only"
	EmailDKIMWeak       = "weak_dkim_key"
	EmailMTASTSTesting  = "mta_sts_not_enforced"
	EmailDMARCPartial   = "dmarc_partial"
	EmailSPFSoftfail    = "spf_softfail"
	EmailDKIMRevoked    = "revoked_dkim_key"
)

var emailOrder = []string{EmailSPFPermissive, EmailSPFManyLookups, EmailNoSPF, EmailParked, EmailNoDMARC,
	EmailDMARCMonitor, EmailDKIMWeak, EmailMTASTSTesting, EmailDMARCPartial, EmailSPFSoftfail, EmailDKIMRevoked}

// MailDomain is the mail posture of one registered domain.
type MailDomain struct {
	Domain       string   `json:"domain"`
	MailServers  []string `json:"mail_providers,omitempty"`
	SPF          string   `json:"spf,omitempty"`
	DMARC        string   `json:"dmarc,omitempty"`
	DMARCPolicy  string   `json:"dmarc_policy,omitempty"`
	DKIMSelector []string `json:"dkim_selectors,omitempty"`
	// DKIMWeak lists selectors whose key is a weak RSA key (under 1024 bits),
	// DKIMRevoked those whose key is revoked (an empty p= tag).
	DKIMWeak    []string `json:"dkim_weak,omitempty"`
	DKIMRevoked []string `json:"dkim_revoked,omitempty"`
	// MTASTSMode is the domain's MTA-STS enforcement mode (enforce, testing
	// or none), read from the mta-sts.<domain> service, or "" when none is
	// stored.
	MTASTSMode string `json:"mta_sts_mode,omitempty"`
	// SPFLookups is the number of DNS-lookup terms a receiver evaluates for
	// the SPF record, through the include tree as far as it is stored.
	SPFLookups int `json:"spf_lookups,omitempty"`
}

// EmailFinding is one domain that stands out.
type EmailFinding struct {
	Kind   string `json:"kind"`
	Domain string `json:"domain"`
	Detail string `json:"detail"`
	Source string `json:"source,omitempty"`
}

// EmailReport is the result of the email lens.
type EmailReport struct {
	lensBase
	Domains   []MailDomain   `json:"domains"`
	Providers []ChangeGroup  `json:"providers"`
	Findings  []EmailFinding `json:"findings"`
}

var emailJSON = semantics.File("email.json")

type emailRules struct {
	License         string            `json:"_license"`
	About           string            `json:"_about"`
	SPFPrefix       string            `json:"spf_prefix"`
	DMARCPrefix     string            `json:"dmarc_prefix"`
	DKIMPrefix      string            `json:"dkim_prefix"`
	DMARCLabel      string            `json:"dmarc_label"`
	DKIMLabel       string            `json:"dkim_label"`
	PermissiveAll   []string          `json:"permissive_all"`
	SoftfailAll     []string          `json:"softfail_all"`
	MonitorPolicies []string          `json:"monitor_policies"`
	NoneSPF         string            `json:"none_spf"`
	Sources         map[string]string `json:"sources"`
	MailProviders   []mailProvider    `json:"mail_providers"`
	PolicyProviders []hostProvider    `json:"policy_providers"`
}

// mailProvider names who receives mail sent to MX hosts its pattern matches.
type mailProvider struct {
	Provider string `json:"provider"`
	Pattern  string `json:"pattern"`
	Source   string `json:"source"`
	re       *regexp.Regexp
}

var loadEmailRules = sync.OnceValue(func() emailRules {
	var r emailRules
	if err := graph.DecodeStrict(emailJSON, &r); err != nil {
		panic("email.json: " + err.Error())
	}
	if r.SPFPrefix == "" || r.DMARCPrefix == "" || r.DMARCLabel == "" || r.DKIMLabel == "" {
		panic("email.json: spf_prefix, dmarc_prefix, dmarc_label and dkim_label are required")
	}
	for i, p := range r.MailProviders {
		if p.Provider == "" || p.Pattern == "" || !strings.HasPrefix(p.Source, "https://") {
			panic("email.json: mail provider " + p.Provider + ": provider, pattern and a documentation source are " +
				"required")
		}

		re, err := regexp.Compile("(?i)" + p.Pattern)
		if err != nil {
			panic("email.json: mail provider " + p.Provider + ": " + err.Error())
		}

		r.MailProviders[i].re = re
	}
	for i, p := range r.PolicyProviders {
		if p.Provider == "" || p.Pattern == "" || !strings.HasPrefix(p.Source, "https://") {
			panic("email.json: policy provider " + p.Provider + ": provider, pattern and a documentation source " +
				"are required")
		}

		re, err := regexp.Compile("(?i)" + p.Pattern)
		if err != nil {
			panic("email.json: policy provider " + p.Provider + ": " + err.Error())
		}

		r.PolicyProviders[i].re = re
	}

	return r
})

// isPolicyProvider reports whether domain is a shared mail-policy provider
// (email.json policy_providers) whose own domain appears in many unrelated
// domains' SPF includes or DMARC reporting addresses, so the spf-authorizes and
// dmarc-reports-to horizontal signals do not read it as common ownership. It is
// secondary to the per-target fanout cap.
func isPolicyProvider(domain string) bool {
	for _, p := range loadEmailRules().PolicyProviders {
		if p.re != nil && p.re.MatchString(domain) {
			return true
		}
	}

	return false
}

// FindEmailSecurity walks the controlled footprint of a domain or
// organization and reports, for each of its registered domains, who handles
// its mail and how its SPF, DMARC and DKIM records protect it from being
// spoofed. It reads only.
func FindEmailSecurity(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (EmailReport, error) {
	var out EmailReport
	s, err := newScope(ctx, g, schema, root, limits, "email")
	if err != nil {
		return out, err
	}

	rules := loadEmailRules()
	apexes := map[string]graph.Asset{}
	dkim := map[string][]string{}
	dkimWeak := map[string][]string{}
	dkimRevoked := map[string][]string{}
	for _, id := range s.order {
		a := s.owned[id]
		if a.Type != "FQDN" {
			continue
		}

		name := graph.FQDNName(a)
		d := graph.RegisteredDomain(name)
		if d == "" || reservedName(d) {
			continue
		}
		if _, ok := apexes[d]; !ok {
			apexes[d] = graph.Asset{}
		}
		if name == d {
			apexes[d] = a
		}
		// selector._domainkey.domain
		if sel, ok := strings.CutSuffix(name, "."+rules.DKIMLabel+"."+d); ok {
			txt, err := graph.TXTValues(ctx, g, a.ID)
			if err != nil {
				return out, err
			}
			for _, t := range txt {
				if !hasPrefixFold(t, rules.DKIMPrefix) {
					continue
				}

				list := dkim[d]
				graph.AddUnique(&list, sel)
				dkim[d] = list

				switch status, bits := dkimKeyHealth(t); status {
				case "revoked":
					l := dkimRevoked[d]
					graph.AddUnique(&l, sel)
					dkimRevoked[d] = l
				case "weak":
					l := dkimWeak[d]
					graph.AddUnique(&l, fmt.Sprintf("%s (%d-bit RSA)", sel, bits))
					dkimWeak[d] = l
				}
				break
			}
		}
	}

	providers := changeTally{examples: 3, groups: map[string]map[string]*ChangeGroup{}}
	keys := make([]string, 0, len(apexes))
	for d := range apexes {
		keys = append(keys, d)
	}

	sort.Strings(keys)
	for _, d := range keys {
		if s.spent() {
			break
		}

		m, err := s.mailDomain(d, apexes[d], rules)
		if err != nil {
			return out, err
		}

		m.DKIMSelector = dkim[d]
		m.DKIMWeak = dkimWeak[d]
		m.DKIMRevoked = dkimRevoked[d]
		for _, p := range m.MailServers {
			providers.add("providers", p, d)
		}

		out.Findings = append(out.Findings, emailFindings(m, rules)...)
		out.Domains = append(out.Domains, m)
	}

	rank := map[string]int{}
	for i, k := range emailOrder {
		rank[k] = i
	}

	sort.SliceStable(out.Findings,
		func(i, j int) bool { return rank[out.Findings[i].Kind] < rank[out.Findings[j].Kind] })
	out.lensBase = s.base()
	out.Providers = markOwn(providers.list("providers"), selfName(s.root, s.owners))
	return out, nil
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// lookupName finds a stored name, in the footprint or by looking it up.
func (s *scope) lookupName(name string) (graph.Asset, bool) {
	for _, id := range s.order {
		if a := s.owned[id]; a.Type == "FQDN" && graph.FQDNName(a) == name {
			return a, true
		}
	}

	resolver, ok := s.w.graph.(graph.AssetResolver)
	if !ok {
		return graph.Asset{}, false
	}

	res, err := resolver.ResolveAsset(s.w.ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: name}, 2)
	if err != nil || len(res.Candidates) == 0 {
		return graph.Asset{}, false
	}

	return res.Candidates[0].Asset, true
}

// mailDomain reads one domain's mail servers and policies.
func (s *scope) mailDomain(domain string, apex graph.Asset, rules emailRules) (MailDomain, error) {
	m := MailDomain{Domain: domain}
	if apex.ID == "" {
		var ok bool
		if apex, ok = s.lookupName(domain); !ok {
			return m, nil
		}
	}

	steps, err := s.w.steps(apex)
	if err != nil {
		return m, err
	}
	for _, st := range steps {
		if !st.forward || !mailRR(st.edge) {
			continue
		}

		name := graph.FQDNName(st.other)
		host := graph.RegisteredDomain(name)
		provider := mailProviderOf(rules, name)
		if provider == "" {
			provider = vendorNameOf(host)
		}
		if s.ownDomains[host] {
			provider = selfName(s.root, s.owners)
		}

		graph.AddUnique(&m.MailServers, provider)
	}

	sort.Strings(m.MailServers)

	txt, err := graph.TXTValues(s.w.ctx, s.w.graph, apex.ID)
	if err != nil {
		return m, err
	}
	for _, t := range txt {
		if hasPrefixFold(t, rules.SPFPrefix) {
			m.SPF = t
		}
	}
	if m.SPF != "" {
		m.SPFLookups = s.spfTreeLookups(m.SPF, rules.SPFPrefix, map[string]bool{domain: true})
	}

	if dm, ok := s.lookupName(rules.DMARCLabel + "." + domain); ok {
		txt, err := graph.TXTValues(s.w.ctx, s.w.graph, dm.ID)
		if err != nil {
			return m, err
		}
		for _, t := range txt {
			if hasPrefixFold(t, rules.DMARCPrefix) {
				m.DMARC = t
				m.DMARCPolicy = dmarcTag(t, "p")
			}
		}
	}

	m.MTASTSMode = s.mtaSTSMode(domain)

	return m, nil
}

// mtaSTSMode returns the MTA-STS enforcement mode published for the domain,
// read from the mta-sts.<domain> HTTPS service's stored property, or "" when
// no policy is stored.
func (s *scope) mtaSTSMode(domain string) string {
	host, ok := s.lookupName("mta-sts." + domain)
	if !ok {
		return ""
	}

	steps, err := s.w.steps(host)
	if err != nil {
		return ""
	}
	for _, st := range steps {
		if !st.forward || st.edge.Label != "port" || st.other.Type != "Service" {
			continue
		}
		if ev, err := s.w.graph.Evidence(s.w.ctx, st.other.ID, 100); err == nil {
			if vals := propertyValues(ev, "mta_sts_mode"); len(vals) > 0 {
				return strings.ToLower(vals[0])
			}
		}
	}
	return ""
}

// mailProviderOf names the provider whose documented MX hosts include host,
// or "" when none does.
func mailProviderOf(rules emailRules, host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, p := range rules.MailProviders {
		if p.re.MatchString(host) {
			return p.Provider
		}
	}

	return ""
}

// Text implements Report.
func (r EmailReport) Text() string {
	var b strings.Builder
	subject := graph.AssetLabel(r.Root)
	if len(r.Owners) > 0 {
		subject += " and " + strings.Join(r.Owners, ", ")
	}

	fmt.Fprintf(&b, "Mail security of %s: %d domain(s) from %s (%d reads).\n", subject,
		len(r.Domains), r.footprintText(), r.Reads)

	titles := map[string]string{EmailSPFPermissive: "SPF lets anyone send", EmailNoSPF: "No SPF record",
		EmailParked: "Domains without mail that can still be spoofed", EmailNoDMARC: "No DMARC record",
		EmailDMARCMonitor: "DMARC monitoring only", EmailDMARCPartial: "DMARC applied to part of the mail",
		EmailSPFSoftfail: "SPF softfail"}
	for _, kind := range emailOrder {
		var lines []string
		for _, f := range r.Findings {
			if f.Kind == kind {
				lines = append(lines, fmt.Sprintf("  %s: %s", f.Domain, f.Detail))
			}
		}
		if len(lines) > 0 {
			fmt.Fprintf(&b, "\n%s (%d):\n%s\n", titles[kind], len(lines), strings.Join(lines, "\n"))
		}
	}
	if len(r.Providers) > 0 {
		b.WriteString("\nMail handled by:\n")
		for _, p := range r.Providers {
			fmt.Fprintf(&b, "  %s: %d domain(s), e.g. %s\n", p.Key, p.Count, strings.Join(p.Examples, ", "))
		}
	}

	b.WriteString("\nThese are stored DNS records, not a live lookup; SPF RFC 7208, DMARC RFC 7489." +
		r.partialNote() + "\n")
	return b.String()
}

// Facts implements Report.
func (r EmailReport) Facts() []string {
	var out []string
	for _, p := range r.Providers {
		out = append(out, "mail by "+p.Key)
	}
	for _, f := range r.Findings {
		out = append(out, f.Kind+" "+f.Domain)
	}

	return out
}
