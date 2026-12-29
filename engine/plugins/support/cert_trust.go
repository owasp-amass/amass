// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"crypto/x509"
	"time"

	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	dbt "github.com/owasp-amass/asset-db/types"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// chainRoots are the authorities a certificate's chain is verified against;
// nil is the system's own, the public certificate authorities.
var chainRoots *x509.CertPool

// ChainVerified reports whether the first of certs was issued under a
// public certificate authority, by way of the certificates after it. It
// asks who issued the certificate and nothing else: not whether it fits the
// host that presented it, nor whether it is still in date (one out of date
// is checked for the last moment it was in), since an authority's word
// about an organization is as good on an old certificate.
func ChainVerified(certs []*x509.Certificate) bool {
	return ChainVerifiedUnder(certs, chainRoots)
}

// ChainVerifiedUnder is ChainVerified against the authorities in roots and
// no others: the ones that issue a kind of certificate the public
// authorities do not, as a mark certificate's are. With no roots it asks
// the system's.
func ChainVerifiedUnder(certs []*x509.Certificate, roots *x509.CertPool) bool {
	if len(certs) == 0 || certs[0] == nil {
		return false
	}
	leaf := certs[0]
	between := x509.NewCertPool()
	for _, c := range certs[1:] {
		if c != nil {
			between.AddCert(c)
		}
	}
	at := time.Now()
	if at.After(leaf.NotAfter) {
		at = leaf.NotAfter.Add(-time.Second)
	} else if at.Before(leaf.NotBefore) {
		at = leaf.NotBefore.Add(time.Second)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil
}

// NoteIssuerCheck records on a stored certificate whether its chain, certs
// with the certificate first, was verified (graph.IssuerCheckProp). Every
// certificate Amass has only on a server's own word gets it, so that what
// reads the certificate later knows whether an authority stands behind what
// it says.
func NoteIssuerCheck(ctx context.Context, sess et.Session, cert *dbt.Entity, certs []*x509.Certificate,
	src *et.Source) {
	NoteIssuerCheckUnder(ctx, sess, cert, certs, chainRoots, src)
}

// NoteIssuerCheckUnder is NoteIssuerCheck against the authorities in roots
// (ChainVerifiedUnder).
func NoteIssuerCheckUnder(ctx context.Context, sess et.Session, cert *dbt.Entity, certs []*x509.Certificate,
	roots *x509.CertPool, src *et.Source) {
	value := graph.IssuerUnverified
	if ChainVerifiedUnder(certs, roots) {
		value = graph.IssuerVerified
	}
	AddProperty(ctx, sess, cert, graph.IssuerCheckProp, value, src)
}

// IssuerUnverified reports whether a stored certificate is one whose chain
// was checked and not verified, by the newest check of it.
func IssuerUnverified(ctx context.Context, sess et.Session, cert *dbt.Entity) bool {
	tags, err := sess.DB().FindEntityTags(ctx, cert, time.Time{}, graph.IssuerCheckProp)
	if err != nil {
		return false
	}
	var value string
	var seen time.Time
	for _, tag := range tags {
		if p, ok := tag.Property.(*oamgen.SimpleProperty); ok && (value == "" || tag.LastSeen.After(seen)) {
			value, seen = p.PropertyValue, tag.LastSeen
		}
	}
	return value == graph.IssuerUnverified
}
