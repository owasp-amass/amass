// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	amassdb "github.com/owasp-amass/amass/v6/internal/db"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/asset-db/repository/clean"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
)

// storeWidth is how many assets of a list are stored at a time. The database
// commits the writes that wait for it together, so stored one by one each
// asset waits out a commit of its own. More than this gains little on SQLite
// and takes the writer from the other handlers.
const storeWidth = 8

// storeTimeout bounds the storing of a list of n assets. It grows with the
// list, by many times what a write takes on a busy database, so a long list is
// stored whole, and a database that stopped answering is still given up on.
func storeTimeout(n int) time.Duration {
	return 30*time.Second + time.Duration(n)*50*time.Millisecond
}

// storeEach calls store for each item, storeWidth of them at a time, and
// returns the entities it gave, in the items' order.
func storeEach(session et.Session, items []string, store func(ctx context.Context, item string) *dbt.Entity) []*dbt.Entity {
	ctx, cancel := context.WithTimeout(session.Ctx(), storeTimeout(len(items)))
	defer cancel()

	var next atomic.Int64
	var wg sync.WaitGroup
	stored := make([]*dbt.Entity, len(items))
	for range min(storeWidth, len(items)) {
		wg.Add(1)
		go func() {
			defer Guard(session, "storing a list of items")
			defer wg.Done()
			for i := int(next.Add(1)) - 1; i < len(items); i = int(next.Add(1)) - 1 {
				stored[i] = store(ctx, items[i])
			}
		}()
	}
	wg.Wait()

	return slices.DeleteFunc(stored, func(e *dbt.Entity) bool { return e == nil })
}

// distinct returns the items without the repeats, in their order. Sources
// often list a name many times.
func distinct(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

// StoreFQDNsWithSource stores the names, each once, with their source, and
// returns those stored. Blacklisted names are left out.
func StoreFQDNsWithSource(session et.Session, names []string, src *et.Source, plugin, handler string) []*dbt.Entity {
	if len(names) == 0 || src == nil {
		return nil
	}

	return storeEach(session, distinct(names), func(ctx context.Context, name string) *dbt.Entity {
		fqdn := &oamdns.FQDN{Name: name}
		if session.Scope().IsBlacklisted(fqdn) {
			return nil
		}
		a, err := CreateAsset(ctx, session, fqdn, src)
		if err != nil || a == nil {
			session.Log().Error("failed to store the name", "name", name, "error", err,
				slog.Group("plugin", "name", plugin, "handler", handler))
			return nil
		}
		return a
	})
}

// StoreEmailsWithSource stores the email addresses in lower case, each once,
// with their source, and returns those stored. Those at blacklisted names are
// left out.
func StoreEmailsWithSource(session et.Session, emails []string, src *et.Source, plugin, handler string) []*dbt.Entity {
	if len(emails) == 0 || src == nil {
		return nil
	}

	addrs := make([]string, 0, len(emails))
	for _, e := range emails {
		// text that is no address is not stored as one
		if e = strings.ToLower(strings.TrimSpace(e)); clean.Email(e) == "" {
			addrs = append(addrs, e)
		}
	}
	return storeEach(session, distinct(addrs), func(ctx context.Context, email string) *dbt.Entity {
		id := &oamgen.Identifier{
			UniqueID: fmt.Sprintf("%s:%s", oamgen.EmailAddress, email),
			ID:       email,
			Type:     oamgen.EmailAddress,
		}
		if session.Scope().IsBlacklisted(id) {
			return nil
		}
		a, err := CreateAsset(ctx, session, id, src)
		if err != nil || a == nil {
			session.Log().Error("failed to store the email address", "email", email, "error", err,
				slog.Group("plugin", "name", plugin, "handler", handler))
			return nil
		}
		TagEmailDomain(ctx, session, a, src)
		return a
	})
}

// CreateServiceAsset returns the service src offers on the port of rel: one
// already stored for it that serv and cert match, or serv created with by as
// its source. The service is linked from src by rel.
func CreateServiceAsset(session et.Session, src *dbt.Entity, rel oam.Relation, serv *oamplat.Service,
	cert *oamcert.TLSCertificate, by *et.Source) (*dbt.Entity, error) {
	var srvs []*dbt.Entity

	ctx, cancel := context.WithTimeout(session.Ctx(), 30*time.Second)
	defer cancel()

	if rport, ok := rel.(*oamgen.PortRelation); ok && src != nil && serv != nil {
		srcs := []*dbt.Entity{src}

		if _, ok := src.Asset.(*oamdns.FQDN); ok {
			// check for IP assresses associated with the FQDN
			if edges, err := session.DB().OutgoingEdges(ctx, src, time.Time{}, "dns_record"); err == nil && len(edges) > 0 {
				ends := amassdb.EdgeEnds(ctx, session.DB(), edges, false)
				for _, edge := range edges {
					if to, ok := ends[edge.ToEntity.ID]; ok {
						if _, ok := to.Asset.(*oamnet.IPAddress); ok {
							srcs = append(srcs, to)
						}
					}
				}
			}
		}

		// go though the hosts that could have previously associated with the service
		for _, s := range srcs {
			if edges, err := session.DB().OutgoingEdges(ctx, s, time.Time{}); err == nil && len(edges) > 0 {
				var ports []*dbt.Edge
				for _, edge := range edges {
					if eport, ok := edge.Relation.(*oamgen.PortRelation); ok &&
						eport.PortNumber == rport.PortNumber && strings.EqualFold(eport.Protocol, rport.Protocol) {
						ports = append(ports, edge)
					}
				}

				ends := amassdb.EdgeEnds(ctx, session.DB(), ports, false)
				for _, edge := range ports {
					if to, ok := ends[edge.ToEntity.ID]; ok {
						if srv, ok := to.Asset.(*oamplat.Service); ok && srv.OutputLen != 0 && srv.OutputLen == serv.OutputLen {
							srvs = append(srvs, to)
						}
					}
				}
			}
		}
	}

	var match *dbt.Entity
	for _, srv := range srvs {
		var num int

		s, valid := srv.Asset.(*oamplat.Service)
		if !valid {
			continue
		}

		// compare some of the service attributes to find a match; a header
		// may be stored with no values
		for _, key := range []string{"Server", "X-Powered-By"} {
			if server1 := serv.Attributes[key]; len(server1) > 0 && server1[0] != "" {
				if server2 := s.Attributes[key]; len(server2) > 0 && server1[0] == server2[0] {
					num++
				} else {
					num--
				}
			}
		}

		if cert != nil {
			if edges, err := session.DB().OutgoingEdges(ctx, srv, time.Time{}, "certificate"); err == nil && len(edges) > 0 {
				var found bool

				ends := amassdb.EdgeEnds(ctx, session.DB(), edges, false)
				for _, edge := range edges {
					if t, ok := ends[edge.ToEntity.ID]; ok {
						if c, ok := t.Asset.(*oamcert.TLSCertificate); ok && SameCertificate(c, cert) {
							found = true
							break
						}
					}
				}

				if found {
					num++
				} else {
					continue
				}
			}
		}

		if num > 0 {
			match = srv
			break
		}
	}

	if match == nil {
		if a, err := CreateAsset(ctx, session, serv, by); err == nil && a != nil {
			match = a
		} else {
			return nil, errors.New("failed to create the OAM Service asset")
		}
	}

	_, err := session.DB().CreateEdge(ctx, &dbt.Edge{
		Relation:   rel,
		FromEntity: src,
		ToEntity:   match,
	})
	return match, err
}

// CreateCertificateChain stores the certificates a server presented, leaf
// first and each with src as its source, and returns the leaf's entity and
// certificate with the findings that link each certificate to its issuer's.
func CreateCertificateChain(sess et.Session, certs []*x509.Certificate,
	src *et.Source) (*dbt.Entity, *x509.Certificate, []*Finding) {
	if len(certs) == 0 {
		return nil, nil, nil
	}

	dur := time.Duration(len(certs)*3) * time.Second
	ctx, cancel := context.WithTimeout(sess.Ctx(), dur)
	defer cancel()

	var findings []*Finding
	var prev, firstAsset *dbt.Entity
	var firstCert *x509.Certificate
	for _, cert := range certs {
		c := X509ToOAMTLSCertificate(cert)
		if c == nil {
			break
		}

		a, err := CreateAsset(ctx, sess, c, src)
		if err != nil {
			break
		}

		if prev == nil {
			firstAsset = a
			firstCert = cert
			// the server chose what to present: whether an authority
			// stands behind it is kept with the certificate
			NoteIssuerCheck(ctx, sess, a, certs, src)
		} else if tls, valid := prev.Asset.(*oamcert.TLSCertificate); valid && a.ID != prev.ID {
			// a chain that carries a certificate twice names one asset
			// twice, and an asset is not its own issuer
			findings = append(findings, &Finding{
				From:     prev,
				FromName: tls.SerialNumber,
				To:       a,
				ToName:   c.SerialNumber,
				ToMeta:   cert,
				Rel:      &oamgen.SimpleRelation{Name: "issuing_certificate"},
			})
		}
		prev = a
	}

	return firstAsset, firstCert, findings
}

// SameCertificate reports whether two certificates are one: the same serial
// number from the same issuer (RFC 5280 makes serial numbers unique per issuer
// only), with the same key, as the Asset Database identifies a certificate.
func SameCertificate(a, b *oamcert.TLSCertificate) bool {
	if a == nil || b == nil {
		return false
	}

	return a.SerialNumber == b.SerialNumber && strings.EqualFold(a.IssuerCommonName, b.IssuerCommonName) &&
		strings.EqualFold(a.AuthorityKeyID, b.AuthorityKeyID) && strings.EqualFold(a.SubjectKeyID, b.SubjectKeyID)
}
