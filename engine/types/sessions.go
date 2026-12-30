// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/owasp-amass/amass/v6/config"
	"github.com/owasp-amass/amass/v6/engine/pubsub"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcon "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"github.com/yl2chen/cidranger"
)

type SessionPipelines map[oam.AssetType]*AssetPipeline

type SessionSemaphone interface {
	Acquire()
	Release()
}

type SessionHTTPClients struct {
	General *http.Client
	Probe   *http.Client
	// Bulk is for data sources that take long to start answering a large
	// query, such as a web archive's index for a whole domain. It is paced like
	// General but waits minutes, not seconds, for the reply.
	Bulk *http.Client
}

type Session interface {
	ID() uuid.UUID
	Ctx() context.Context
	Log() *slog.Logger
	PubSub() *pubsub.Logger
	NetSem() SessionSemaphone
	Config() *config.Config
	Scope() Scope
	StartTime() time.Time
	DB() repository.Repository
	Backlog() Backlog
	Pipelines() SessionPipelines
	Clients() *SessionHTTPClients
	CIDRanger() cidranger.Ranger
	TmpDir() string
	Stats() *SessionStats
	// NameKinds is the decider of names that may be a person's or an
	// organization's, or nil when the session has none.
	NameKinds() NameKindDecider
	// AccountRelevance is the decider of username leads, or nil when the
	// session has none.
	AccountRelevance() AccountRelevanceDecider
	Done() bool
	Kill()
}

type Association struct {
	Submission *dbt.Entity
	// Through is the asset with associative value that ties the submission
	// to the scope: a registration record or a certificate.
	Through    *dbt.Entity
	BestMatch  *dbt.Entity
	Evidence   []*dbt.Entity
	Rationale  string
	Confidence int
}

type Scope interface {
	// Methods for modifying and querying the scope
	Add(a oam.Asset) bool
	IsAssetInScope(a oam.Asset, conf int) (oam.Asset, int)
	AddBlacklist(name string)
	IsBlacklisted(a oam.Asset) bool

	// Methods that support detecting association
	IsAssociated(req *Association) ([]*Association, error)
	AssetsWithAssociation(asset *dbt.Entity) []*dbt.Entity

	// Methods for adding and getting FQDNs
	Domains() []string
	FQDNs() []*oamdns.FQDN
	AddDomain(d string) bool

	// Methods for adding and getting IP addresses
	Addresses() []string
	AddAddress(addr string) bool
	IPAddresses() []*oamnet.IPAddress

	// Methods for adding and getting Netblocks
	CIDRs() []string
	AddCIDR(cidr string) bool
	Netblocks() []*oamnet.Netblock

	// Methods for adding and getting autonomous systems
	ASNs() []int
	AddASN(asn int) bool
	AutonomousSystems() []*oamnet.AutonomousSystem

	// Methods for adding and getting Organizations
	AddOrgByName(o string) bool
	Organizations() []*oamorg.Organization

	// Methods for adding and getting StreetAddresses
	StreetAddresses() []*oamcon.StreetAddress
	AddStreetAddress(loc *oamcon.StreetAddress) bool

	// Admission into scope (admission.go)
	Admitter
}

// Backlog is the durable, per-session work backlog with claim/lease semantics.
// Items are:
//   - Enqueued (queued)
//   - Claimed (leased/in-flight)
//   - Acked (done) or Released (returned to queued)
type Backlog interface {
	Has(e *dbt.Entity) bool

	Enqueue(e *dbt.Entity) error

	// ClaimNext leases up to num entities of this asset type.
	// Claimed items will not be returned again until Ack/Release or lease expiry.
	ClaimNext(atype oam.AssetType, num int) ([]*dbt.Entity, error)

	// Ack marks completion (done). Call on actual completion (e.g. pipeline finished).
	Ack(e *dbt.Entity, enforceOwner bool) error

	// Release returns a leased item back to queued (e.g. backpressure/admission failure).
	Release(e *dbt.Entity, atype oam.AssetType, enforceOwner bool) error

	Counts(atype oam.AssetType) (queued, leased, done int64, err error)

	// Finished returns those of the entity IDs whose work is done: acked,
	// and not enqueued again since.
	Finished(ids ...string) map[string]bool

	Close() error
}

// WorkerStats is what one worker of a job, an engine session, is doing: is
// it still there, its background work, the items it holds and did, and the
// requests its main model was sent (admissions and names it decided).
type WorkerStats struct {
	Worker     string `json:"worker"`
	Live       bool   `json:"live"`
	Leased     int64  `json:"leased"`
	Done       int64  `json:"done"`
	Background int    `json:"background"`
	ModelCalls int64  `json:"modelCalls"`
}

type SessionStats struct {
	sync.RWMutex
	WorkItemsCompleted int `json:"workItemsCompleted"`
	WorkItemsTotal     int `json:"workItemsTotal"`
	// UnansweredSources names the data sources that gave no answer about a
	// domain (NoteUnanswered), in order.
	UnansweredSources []string `json:"unansweredSources,omitempty"`
	// background counts work running outside the backlog, such as an
	// attribution pass, so the session is not reported finished while a
	// plugin still has work that can produce new assets; backgroundDone the
	// units finished with DoneBackground, which count as completed work
	// items, so long background work shows progress.
	background     int
	backgroundDone int
	// optional is how many units of the background work the run may end
	// without, such as a lane's job or a request a data source put off, and
	// settled when nothing else was left of the run's work (Held).
	optional int
	settled  time.Time
	// writeFailures counts the session's database writes that failed, by
	// kind (NoteWriteFailure).
	writeFailures map[string]int
	// lateWrites counts the writes that reached an asset the session had
	// removed, by the plugin function that made them (NoteLateWrite).
	lateWrites map[string]int
}

// maxWriteFailureKinds bounds the kinds of failed write a session tells
// apart; further kinds are counted together.
const maxWriteFailureKinds = 64

// NoteWriteFailure counts a database write of the session that failed, and
// returns how many of its kind have now failed, so the first can be logged.
func (ss *SessionStats) NoteWriteFailure(kind string) int {
	ss.Lock()
	defer ss.Unlock()

	if ss.writeFailures == nil {
		ss.writeFailures = map[string]int{}
	}
	if _, known := ss.writeFailures[kind]; !known && len(ss.writeFailures) >= maxWriteFailureKinds {
		kind = "other"
	}
	ss.writeFailures[kind]++
	return ss.writeFailures[kind]
}

// NoteUnanswered records that the data source named gave no answer, so the
// run may lack what it knows, until NoteAnswered.
func (ss *SessionStats) NoteUnanswered(source string) {
	ss.Lock()
	defer ss.Unlock()

	if i, found := slices.BinarySearch(ss.UnansweredSources, source); !found {
		ss.UnansweredSources = slices.Insert(ss.UnansweredSources, i, source)
	}
}

// NoteAnswered records that the data source named answered after all.
func (ss *SessionStats) NoteAnswered(source string) {
	ss.Lock()
	defer ss.Unlock()

	if i, found := slices.BinarySearch(ss.UnansweredSources, source); found {
		ss.UnansweredSources = slices.Delete(ss.UnansweredSources, i, i+1)
	}
}

// NoteLateWrite counts a write that reached an asset the session had
// removed, made by the plugin function named.
func (ss *SessionStats) NoteLateWrite(caller string) {
	ss.Lock()
	defer ss.Unlock()

	if ss.lateWrites == nil {
		ss.lateWrites = map[string]int{}
	}
	if _, known := ss.lateWrites[caller]; !known && len(ss.lateWrites) >= maxWriteFailureKinds {
		caller = "other"
	}
	ss.lateWrites[caller]++
}

// LateWrites returns how many writes reached an asset the session had
// removed, by the plugin function that made them.
func (ss *SessionStats) LateWrites() map[string]int {
	ss.RLock()
	defer ss.RUnlock()

	out := make(map[string]int, len(ss.lateWrites))
	for caller, n := range ss.lateWrites {
		out[caller] = n
	}
	return out
}

// WriteFailures returns how many of the session's database writes failed,
// by kind.
func (ss *SessionStats) WriteFailures() map[string]int {
	ss.RLock()
	defer ss.RUnlock()

	out := make(map[string]int, len(ss.writeFailures))
	for kind, n := range ss.writeFailures {
		out[kind] = n
	}
	return out
}

// AddBackground adds n (which may be negative) to the session's background
// work. Each pending unit counts as an incomplete work item.
func (ss *SessionStats) AddBackground(n int) {
	ss.Lock()
	defer ss.Unlock()

	ss.background = max(0, ss.background+n)
}

// DoneBackground finishes n units of the session's background work, which
// count as completed work items from then on.
func (ss *SessionStats) DoneBackground(n int) {
	ss.Lock()
	defer ss.Unlock()

	n = min(n, ss.background)
	ss.background -= n
	ss.backgroundDone += n
}

// BackgroundDone returns the background work units finished.
func (ss *SessionStats) BackgroundDone() int {
	ss.RLock()
	defer ss.RUnlock()

	return ss.backgroundDone
}

// Background returns the session's pending background work.
func (ss *SessionStats) Background() int {
	ss.RLock()
	defer ss.RUnlock()

	return ss.background
}

// AddOptional adds n (which may be negative) to the units of the background
// work, counted with AddBackground too, that the run waits for no longer
// than options.background_hold once its other work is done.
func (ss *SessionStats) AddOptional(n int) {
	ss.Lock()
	defer ss.Unlock()

	if ss.optional = max(0, ss.optional+n); ss.optional == 0 {
		ss.settled = time.Time{}
	}
}

// Held reports whether the run has had nothing left but optional background
// work for as long as hold (options.background_hold): what has not begun by
// then is left for the next run. The time counts from the first call that
// found nothing else left.
func (ss *SessionStats) Held(hold time.Duration) bool {
	ss.Lock()
	defer ss.Unlock()

	if ss.WorkItemsTotal-ss.WorkItemsCompleted > ss.optional {
		ss.settled = time.Time{}
		return false
	}
	if ss.settled.IsZero() {
		ss.settled = time.Now()
	}
	return time.Since(ss.settled) >= hold
}

type SessionManager interface {
	NewSession(cfg *config.Config) (Session, error)
	AddSession(s Session) error
	CancelSession(id uuid.UUID)
	GetSession(id uuid.UUID) Session
	GetSessions() []Session
	Shutdown()
}

type AmassRangerEntry interface {
	Network() net.IPNet
	AutonomousSystem() int
	Source() *Source
}
