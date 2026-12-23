// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/internal/fingerprint"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

var servicesJSON = semantics.File("services.json")

type serviceRules struct {
	License              string           `json:"_license"`
	About                string           `json:"_about"`
	ServiceRelationTypes []string         `json:"service_relation_types"`
	CertificatePurpose   string           `json:"certificate_purpose"`
	ProductPurpose       string           `json:"product_purpose"`
	SoftwareHeaders      []string         `json:"software_headers"`
	ExpectedPorts        map[string][]int `json:"expected_ports"`
	CertWarningDays      int              `json:"certificate_warning_days"`
}

var loadServiceRules = sync.OnceValue(func() serviceRules {
	var r serviceRules
	if err := graph.DecodeStrict(servicesJSON, &r); err != nil {
		panic("services.json: " + err.Error())
	}
	if len(r.ServiceRelationTypes) == 0 || r.CertificatePurpose == "" || r.CertWarningDays < 1 {
		panic("services.json: service_relation_types, certificate_purpose and certificate_warning_days are required")
	}

	return r
})

// serviceNow is the clock certificate expiry is measured against; tests
// replace it.
var serviceNow = time.Now

// ServiceCertificate is a certificate a service presented.
type ServiceCertificate struct {
	Subject  string `json:"subject"`
	Issuer   string `json:"issuer,omitempty"`
	NotAfter string `json:"not_after,omitempty"`
	// Expired and ExpiresSoon compare NotAfter with the time of the run;
	// SelfIssued reports a certificate whose issuer is its subject.
	Expired     bool `json:"expired,omitempty"`
	ExpiresSoon bool `json:"expires_soon,omitempty"`
	SelfIssued  bool `json:"self_issued,omitempty"`
}

// ExposedService is one stored service and where it listens.
type ExposedService struct {
	Service     graph.Asset `json:"service"`
	ServiceType string      `json:"service_type,omitempty"`
	Endpoints   []string    `json:"endpoints"`
	Ports       []string    `json:"ports"`
	// Software is the software the stored response headers name ("header:
	// value") and its NodeInfo document names ("nodeinfo: name/version").
	Software []string `json:"software,omitempty"`
	Products []string `json:"products,omitempty"`
	// Identified is software the stored headers or banner name, matched by
	// the fingerprint catalog; Products are the products stored for it.
	Identified   []IdentifiedProduct  `json:"identified,omitempty"`
	Certificates []ServiceCertificate `json:"certificates,omitempty"`
	// UnusualPorts are ports outside expected_ports for the service type.
	UnusualPorts []string `json:"unusual_ports,omitempty"`
	// Unsupported are identified products in release lines their makers
	// no longer support (software_lifecycle.json).
	Unsupported []UnsupportedRelease `json:"unsupported,omitempty"`

	// stored are the Product assets stored for the service, which Products
	// names; the vulnerable software lens points at them.
	stored []graph.Asset
	// witness are the stored edges from its hosts to it, for an answer's
	// evidence (serviceWitnesses at most).
	witness []graph.WitnessEdge
}

// serviceWitnesses is how many of a service's host edges are kept as its
// evidence.
const serviceWitnesses = 3

// ServicesReport is the result of the services lens.
type ServicesReport struct {
	Root      graph.Asset `json:"root"`
	Owners    []string    `json:"owners,omitempty"`
	Footprint int         `json:"footprint"`
	// SummarizedAddresses counts held-netblock addresses with no stored name
	// or service, summarized rather than counted in Footprint.
	SummarizedAddresses int              `json:"summarized_addresses,omitempty"`
	Hosts               int              `json:"hosts"`
	Services            []ExposedService `json:"services"`
	ByType              map[string]int   `json:"by_type"`
	// ByProduct counts the services each identified product and version
	// runs on ("nginx 1.18.0").
	ByProduct map[string]int `json:"by_product"`
	ByPort    map[string]int `json:"by_port"`
	// Buckets are the object-storage buckets the footprint's names are, or
	// alias to, as the bucket probe stored them.
	Buckets []StoredBucket `json:"buckets,omitempty"`
	// Applications are the web applications recognized from the stored
	// URLs (web_applications.json).
	Applications []WebApplication `json:"applications,omitempty"`
	// Crawled is the software the crawled pages of each host name in their
	// answers' headers.
	Crawled   []CrawledSoftware `json:"crawled,omitempty"`
	Reads     int               `json:"reads"`
	Truncated bool              `json:"truncated"`
	Reason    string            `json:"reason,omitempty"`
}

// LensServices asks for the services stored for what a domain or
// organization controls, with the software they run and their
// certificates. The answer is built in Go; nothing is written.
const LensServices = "services"

// FindServices lists the services stored for the names, addresses and URLs
// a domain or organization controls, with their ports, the software their
// responses name, their certificates and products, and what stands out:
// unusual ports and expired, expiring or self-issued certificates. It walks
// the controlled footprint as the vendors lens does and reads only.
func FindServices(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (ServicesReport, error) {
	out := ServicesReport{Root: root, ByType: map[string]int{}, ByPort: map[string]int{}, ByProduct: map[string]int{}}
	meaning := graph.MeaningsOf(schema)
	if schema == nil || meaning == nil {
		return out, errors.New("the services lens requires relationship semantics")
	}

	bounded, ok := g.(graph.BoundedGraph)
	if !ok {
		return out, errors.New("bounded graph reader required")
	}
	if err := limits.Validate(); err != nil {
		return out, err
	}

	report := ThirdPartyReport{Root: root, FootprintTypes: map[string]int{}}
	w := newLensWalker(ctx, g, bounded, meaning, schema.Relations(), root, &report)
	w.limit(limits)
	// The services lens reports what is hosted, so it summarizes a held
	// netblock's empty addresses like the scoped lenses (see newScope).
	w.summarizeBareAddrs = summarizeBareAddrLenses[LensServices]
	roots := []graph.Asset{root}
	owners, err := w.footprintOwners(root)
	if err != nil {
		return out, err
	}
	for _, o := range owners {
		out.Owners = append(out.Owners, graph.AssetLabel(o))
		roots = append(roots, o)
	}

	owned, order, err := w.controlledFootprint(roots)
	if err != nil {
		return out, err
	}

	out.Footprint = len(owned)

	rules := loadServiceRules()
	services := map[string]*ExposedService{}
	var ids []string
	hosts := map[string]bool{}
	for _, id := range order {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if w.outOfReads() {
			w.truncate("database read limit")
			break
		}

		host := owned[id]
		steps, err := w.steps(host)
		if err != nil {
			return out, err
		}
		for _, s := range steps {
			if !s.forward || !slices.Contains(rules.ServiceRelationTypes, s.edge.Type) {
				continue
			}

			svc, ok := services[s.other.ID]
			if !ok {
				svc, err = describeService(w, s.other, rules)
				if err != nil {
					return out, err
				}

				services[s.other.ID] = svc
				ids = append(ids, s.other.ID)
			}

			hosts[host.ID] = true
			port := RelationDetail(s.edge)
			endpoint := graph.AssetLabel(host)
			if port != "" {
				endpoint += ":" + strings.Split(port, "/")[0]
			}

			graph.AddUnique(&svc.Endpoints, endpoint)
			if len(svc.witness) < serviceWitnesses {
				svc.witness = append(svc.witness, WitnessOf(s.edge, host, s.other))
			}
			if port != "" {
				graph.AddUnique(&svc.Ports, port)
				if !portExpected(rules, svc.ServiceType, port) {
					graph.AddUnique(&svc.UnusualPorts, port)
				}
			}
		}
	}

	// Object-storage buckets are not listening services: the bucket probe
	// stores each as a CloudResource on its host's "cloud_resource" relation. Bucket
	// hosts are usually CNAME targets rather than footprint members, so
	// inventory the buckets the footprint's names are, or alias to.
	var buckets bucketInventory
	for _, id := range order {
		if ctx.Err() != nil || w.outOfReads() {
			break
		}
		a := owned[id]
		if a.Type != "FQDN" {
			continue
		}

		host, ok, berr := bucketHost(w, a)
		if berr != nil {
			return out, berr
		}
		if !ok {
			continue
		}
		sb, ok, berr := storedBucket(w, host)
		if berr != nil {
			return out, berr
		}
		if ok {
			buckets.add(sb, host, a)
		}
	}
	out.Buckets = buckets.list()

	// The software the crawled pages' answers name, by host: what a page
	// says it runs that the service probes may not have seen.
	for _, id := range order {
		if ctx.Err() != nil {
			break
		}
		if a := owned[id]; a.Type == "FQDN" {
			if cs, ok := crawledSoftware(ctx, g, a); ok {
				out.Crawled = append(out.Crawled, cs)
			}
		}
	}
	sort.Slice(out.Crawled, func(i, j int) bool { return out.Crawled[i].Host < out.Crawled[j].Host })

	for _, id := range ids {
		svc := services[id]
		sort.Strings(svc.Endpoints)
		sort.Strings(svc.Ports)
		out.Services = append(out.Services, *svc)
		kind := svc.ServiceType
		if kind == "" {
			kind = "unknown"
		}

		out.ByType[kind]++
		for _, p := range svc.Ports {
			out.ByPort[p]++
		}
		for _, name := range svc.Runs() {
			out.ByProduct[name]++
		}
	}

	sort.SliceStable(out.Services, func(i, j int) bool {
		a, b := out.Services[i], out.Services[j]
		if serviceNotable(a) != serviceNotable(b) {
			return serviceNotable(a)
		}
		if len(a.Endpoints) != len(b.Endpoints) {
			return len(a.Endpoints) > len(b.Endpoints)
		}

		return a.Service.ID < b.Service.ID
	})

	assets := make([]graph.Asset, 0, len(order))
	for _, id := range order {
		assets = append(assets, owned[id])
	}

	out.Applications = identifyWebApplications(assets)
	out.Hosts = len(hosts)
	out.SummarizedAddresses = report.SummarizedAddresses
	out.Reads = report.Reads
	out.Truncated, out.Reason = report.Truncated, report.Reason
	return out, nil
}

// describeService reads a service's type, the software its response
// headers name, and the certificates and products stored for it.
func describeService(w *lensWalker, svc graph.Asset, rules serviceRules) (*ExposedService, error) {
	out := &ExposedService{Service: svc, ServiceType: graph.ContentString(svc, "service_type")}
	out.Software = serviceAnswer(svc).named(rules.SoftwareHeaders)
	out.Identified = identifyProducts(svc)
	for _, p := range out.Identified {
		if u, ok := unsupportedRelease(p); ok {
			out.Unsupported = append(out.Unsupported, u)
		}
	}

	steps, err := w.steps(svc)
	if err != nil {
		return nil, err
	}
	for _, s := range steps {
		if !s.forward {
			continue
		}
		switch {
		case s.purpose == rules.CertificatePurpose:
			out.Certificates = append(out.Certificates, certificateOf(s.other, rules.CertWarningDays))
		case s.purpose == rules.ProductPurpose:
			graph.AddUnique(&out.Products, graph.AssetLabel(s.other))
			out.stored = append(out.stored, s.other)
		case s.edge.Label == "fingerprint" &&
			graph.ContentString(s.other, "id_type") == fingerprint.NodeInfoSoftware:
			// the server software its NodeInfo document names
			graph.AddUnique(&out.Software, "nodeinfo: "+graph.ContentString(s.other, "id"))
		}
	}

	return out, nil
}

// Runs returns the software the service runs, each product and version
// once: what its own headers and banner name (Identified), then the
// products stored for it (Products), which also hold what its crawled pages
// named, such as a library. A stored product that an identified one names
// or is stored as, with a version or without, is the same software and is
// not counted again;
// nor is a product stored beside its own release, which the service is
// linked to as well.
func (s ExposedService) Runs() []string {
	var out []string
	named := map[string]bool{}
	for _, p := range s.Identified {
		graph.AddUnique(&out, strings.TrimSpace(p.Product+" "+p.Version))
		named[strings.ToLower(p.Product)] = true
		// the larger product stored for it is the same software
		if stored, _ := p.Stored(); stored != p.Product {
			named[strings.ToLower(stored)] = true
		}
	}
	for _, stored := range s.Products {
		l := strings.ToLower(stored)
		if named[l] || slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, stored) }) ||
			slices.ContainsFunc(s.Products, func(o string) bool { return strings.HasPrefix(strings.ToLower(o), l+" ") }) {
			continue
		}
		out = append(out, stored)
	}
	return out
}

// certificateOf summarizes a certificate and how it compares with the time
// of the run.
func certificateOf(cert graph.Asset, warningDays int) ServiceCertificate {
	c := ServiceCertificate{Subject: graph.ContentString(cert, "subject_common_name"),
		Issuer: graph.ContentString(cert, "issuer_common_name"), NotAfter: graph.ContentString(cert, "not_after")}
	if c.Subject == "" {
		c.Subject = graph.AssetLabel(cert)
	}

	c.SelfIssued = c.Issuer != "" && strings.EqualFold(c.Issuer, c.Subject)

	// Certificates are stored with or without a time zone; one without is UTC.
	if t, ok := parseRecordDate(c.NotAfter); ok {
		now := serviceNow()
		c.Expired = t.Before(now)
		c.ExpiresSoon = !c.Expired && t.Before(now.AddDate(0, 0, warningDays))
	}

	return c
}

// portExpected reports whether a port ("443/TCP") is one expected_ports lists
// for the service type; a type without a list expects any port.
func portExpected(rules serviceRules, kind, port string) bool {
	ports, ok := rules.ExpectedPorts[kind]
	if !ok {
		return true
	}

	var n int
	if _, err := fmt.Sscanf(port, "%d", &n); err != nil {
		return true
	}

	return slices.Contains(ports, n)
}

func serviceNotable(s ExposedService) bool {
	if len(s.UnusualPorts) > 0 || len(s.Unsupported) > 0 {
		return true
	}
	for _, c := range s.Certificates {
		if c.Expired || c.ExpiresSoon || c.SelfIssued {
			return true
		}
	}

	return false
}

// FormatServicesReport renders the services lens for a terminal.
func FormatServicesReport(r ServicesReport) string {
	var b strings.Builder
	scope := graph.AssetLabel(r.Root)
	if len(r.Owners) > 0 {
		scope += " and " + strings.Join(r.Owners, ", ")
	}

	fmt.Fprintf(&b, "Services exposed by %s: %d service(s) on %d host(s), from %d controlled asset(s) (%d reads).\n",
		scope, len(r.Services), r.Hosts, r.Footprint, r.Reads)
	b.WriteString(summarizedNote(r.SummarizedAddresses))
	if len(r.Services) == 0 {
		b.WriteString("No service is stored for its names, addresses or URLs. Services are stored by the HTTP and " +
			"SSH probes during an active enumeration.\n")
		writeBuckets(&b, r.Buckets)
		writeWebApplications(&b, r.Applications)
		writeCrawledSoftware(&b, r.Crawled)
		return b.String()
	}

	counts := func(title string, m map[string]int) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}

		sort.Slice(keys, func(i, j int) bool {
			if m[keys[i]] != m[keys[j]] {
				return m[keys[i]] > m[keys[j]]
			}

			return keys[i] < keys[j]
		})
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
		}

		fmt.Fprintf(&b, "%s: %s\n", title, strings.Join(parts, ", "))
	}
	counts("By type", r.ByType)
	counts("By port", r.ByPort)
	if len(r.ByProduct) > 0 {
		counts("Identified software", r.ByProduct)
	}

	var notes []string
	for _, s := range r.Services {
		where := s.Endpoints[0]
		if len(s.Endpoints) > 1 {
			where += fmt.Sprintf(" and %d more", len(s.Endpoints)-1)
		}
		for _, p := range s.UnusualPorts {
			notes = append(notes, fmt.Sprintf("%s service on unusual port %s (%s)", s.ServiceType, p, where))
		}
		for _, u := range s.Unsupported {
			notes = append(notes, fmt.Sprintf("runs %s (%s)", u, where))
		}
		for _, c := range s.Certificates {
			switch {
			case c.Expired:
				notes = append(notes, fmt.Sprintf("expired certificate for %s since %s (%s)", c.Subject,
					c.NotAfter, where))
			case c.ExpiresSoon:
				notes = append(notes, fmt.Sprintf("certificate for %s expires %s (%s)", c.Subject, c.NotAfter, where))
			}
			if c.SelfIssued {
				notes = append(notes, fmt.Sprintf("self-issued certificate for %s (%s)", c.Subject, where))
			}
		}
	}
	if len(notes) > 0 {
		b.WriteString("\nWhat stands out:\n")
		for _, n := range notes {
			b.WriteString("  " + n + "\n")
		}
	}

	b.WriteString("\nServices:\n")
	for _, s := range r.Services {
		kind := s.ServiceType
		if kind == "" {
			kind = "service"
		}

		fmt.Fprintf(&b, "  %s on %s (%s)", kind, strings.Join(s.Endpoints, ", "), strings.Join(s.Ports, ", "))
		if len(s.Software) > 0 {
			fmt.Fprintf(&b, "; %s", strings.Join(s.Software, "; "))
		}
		if len(s.Identified) > 0 {
			names := make([]string, 0, len(s.Identified))
			for _, p := range s.Identified {
				names = append(names, p.Label())
			}

			fmt.Fprintf(&b, "; runs %s", strings.Join(names, ", "))
		}
		if len(s.Products) > 0 {
			fmt.Fprintf(&b, "; stored products: %s", strings.Join(s.Products, ", "))
		}
		for _, c := range s.Certificates {
			fmt.Fprintf(&b, "; certificate %s", c.Subject)
			if c.Issuer != "" {
				fmt.Fprintf(&b, " from %s", c.Issuer)
			}
			if c.NotAfter != "" {
				fmt.Fprintf(&b, " until %s", c.NotAfter)
			}
		}

		b.WriteString("\n")
	}

	writeBuckets(&b, r.Buckets)
	writeWebApplications(&b, r.Applications)
	writeCrawledSoftware(&b, r.Crawled)
	b.WriteString("These are services stored by past probes, not a live scan. Identified software is read from " +
		"stored headers and banners, which software can hide or fake.")
	if r.Truncated {
		fmt.Fprintf(&b, " Results are partial (%s)%s", r.Reason, partialAdvice(r.Reason))
	}

	b.WriteString("\n")
	return b.String()
}

// writeCrawledSoftware writes the software each host's crawled pages name.
func writeCrawledSoftware(b *strings.Builder, crawled []CrawledSoftware) {
	if len(crawled) == 0 {
		return
	}
	b.WriteString("\nSoftware the crawled pages name:\n")
	for _, c := range crawled {
		labels := make([]string, 0, len(c.Identified))
		for _, p := range c.Identified {
			labels = append(labels, p.Label())
		}
		fmt.Fprintf(b, "  %s: %s (from %d answer(s))", c.Host, strings.Join(labels, ", "), c.Answers)
		for _, u := range c.Unsupported {
			fmt.Fprintf(b, "; %s is no longer supported", strings.TrimSpace(u.Product+" "+u.Version))
		}
		b.WriteString("\n")
	}
}
