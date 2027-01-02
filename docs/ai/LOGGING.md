# What the engine logs

A session's log goes to its subscribers (the client's stream) and to the
engine's log. Credentials a URL carries are taken out on the way
([SECRETS.md](SECRETS.md), "Keys in logs").

## Database writes that fail

A plugin often goes on without what it failed to store, so a failed write
must leave a trace on its own. `support.WriteFailed(sess, write, err)` does
that:

- the session counts the failure by kind (`et.SessionStats.NoteWriteFailure`);
- the first failure of each kind is logged as a warning, `database write
  failed`, with `write` (what was being written), `kind`, `caller` (the
  plugin function that made the write) and `error`;
- when the session ends, `database writes failed` gives each kind's count,
  in the session's log and in the engine's. A session whose writes all
  succeeded logs neither.

A kind is what was written plus the error with its values taken out: a
timeout is `timed out`, and any other error is its text up to the first
quoted value, with each number written as `N`. Errors that differ only in
the key or the size they mention are one kind, so a failure that repeats
ten thousand times is one warning and one count. A session tells at most 64
kinds apart. A write cut off because the session ended is not counted.

The shared helpers report their own failures: `LinkAsset`, `Relate` and
`Link`, `AddSource`, `AddProperty`, `AddEdgeProperty`, `StoreFingerprint`.
A plugin that writes through the repository directly calls `WriteFailed`
with the error instead of discarding it; a simple property is better
written with `support.AddProperty`, which records the plugin's source on
the property (its `data_source` field). A property is one per collector: the
same name and value from two plugins are two tags, each removable on its
own.

## Writes to assets the session removed

The session stores a swept address before it looks into it, and removes
the ones nothing answered for (`support.pruneDead`). An address is judged
only after the session has finished its own work on it. The sweep budget
asks the session's backlog which addresses are done (`et.Backlog.Finished`,
the work queue's `WorkDone`) and starts both clocks there: two minutes to
show a hit (`sweepSettle`), then ten more before removal (`sweepPruneAge`).
`pruneDead` asks again before it removes anything, for the address and for
its reverse DNS alias, and leaves both while either still has work queued.

The clocks once ran from the sweep itself. In an active run the probes slow
the address pipeline, so swept addresses waited in the queue longer than the
clocks allowed: handlers then ran on assets that were gone, an address
removed while still queued was dropped without a trace, and a hit found
after the wait earned its netblock no sweep budget.

A write can still reach an asset the session removed, when another asset's
handler holds it. That is not a failure of the database, and it is not
logged as one: `support` remembers what the session removed
(`entityRemoved`), counts such a write by the plugin function that made it
(`et.SessionStats.NoteLateWrite`, named by `pluginCaller`, which also names
the handlers in the package `engine/plugins` itself), and the session's
last log lines give the counts as `writes to assets the session had
removed`. The counts should be small. A large one says assets are being
removed while the session still works on them.

The mark that a plugin monitored an asset (`support.MarkAssetMonitored`,
the `last_monitored` property) is such a write. A mark that could not be
stored used to leave no trace; it is now reported as the others are
(`writeFailedFor`): a late write when the session removed the asset, a
failed write otherwise, a timeout of its three seconds included.

## How a session ended

`Session.logEnd` (`engine/sessions/session_end.go`) writes one line when a
session ends, before its summaries:

`Session ended` with `reason`, `ran`, `finished`, `work_items_completed`,
`work_items_total` and the group `handled` (how many assets of each type the
session worked through, from its backlog).

- `reason` is what ended it: `its client ended it`, `its job had no work
  left` (a pool worker), `its job ended`, `the engine is shutting down`, `it
  could not be set up`, or `not recorded`. The first reason recorded stands
  (`noteEnd`).
- A client does not say why it ends a session, so `finished` (all the work
  the session had was done) is what tells a completed run from one that was
  stopped or timed out.

The session's log already reaches the engine's own log through its tee
(`createSession`), so the closing summaries (`database calls`, `database
writes failed`, `shared network use`) are written once. They were written a
second time to the engine's log directly, which is why each appeared twice.

## Messages are constant

A log message is a constant, and what it is about goes in attributes:
`"failed to query Overpass", "name", name, "error", err`, never
`fmt.Sprintf("failed to query Overpass for %s: %s", name, err)`. A constant
message can be counted and filtered, and a value in an attribute is
scrubbed and quoted by the handler. The conventions:

- the error is `error`. A session's log takes the error itself (its
  `scrubHandler` turns it into text without credentials); a plugin's or the
  engine's own logger takes `err.Error()`, so the error has to be non-nil
  there;
- the subject is named for what it is: `name`, `org`, `id`, `domain`,
  `url`, `phone`, `fqdn`, `publisher`, `proposal`;
- who decided is `decided_by` (a model's name, `model`, or a reviewer),
  not a suffix of the message;
- every plugin line carries the group `plugin` with `name`, and `handler`
  when the plugin has several. The attribution plugin's `AI ...` lines
  have it too.

About 170 calls were converted on 2026-12-03, and four of them had logged
`err.Error()` where `err` could be nil.

## Relationship lines

`relationship discovered` is the line a plugin logs for each relationship it
stores, and was three quarters of the engine's log. A session's log is a tee
of its client's stream and the engine's log (`createSession`); the engine's
side of the tee is a `relationshipHandler`
(`engine/sessions/relationships.go`), which counts each of these lines by
its `relation` attribute (the text, or the label of an Open Asset Model
relation) and passes it on only when `AMASS_LOG_RELATIONSHIPS` is true. The
client's side is untouched. `Session.kill` writes the counts once, after
`Session ended`: `relationships discovered` with `total` and the group
`by_relation`. A plugin logs the line through the session's log
(`e.Session.Log()`), never its own, or it is neither counted nor left out.

## What a plugin did

`support.Tallies` (`engine/plugins/support/tally.go`) counts, for each
session, what a plugin did by outcome, and logs the counts once when the
session ends, or when the plugin stops. A plugin gives the number of
outcomes and a function that turns a session's counts into a message and
attributes (`support.CountAttrs` names the counts that are not zero). The
message is constant; the values are attributes.
`support.NewCountTallies(msg, keys, &plugin.log)` is the short form for a
line that is a constant message and its counts. `Record` counts that a step
was taken and `Add` counts what it gave (pages, names, netblocks). A
session a plugin did nothing in gets no line from it.

| Plugin | Line | Counts |
|:--|:--|:--|
| HTTP probes | `HTTP probes` | `pages`, `redirects`, `no_answer`, `internal_address`, `not_stored`, one for each port probed |
| SSH probes | `SSH host keys recorded for N of M probed addresses` | `recorded`, `no_answer`, `not_ssh`, `no_host_key`, `store_failed`, `already_probed`, `reserved`, `passive` |
| Each reputation publisher | `reputation lists checked` | `addresses` and `netblocks` checked, `listed` (of those, on a list), `no_list` (checks made with none of the publisher's lists to be had) |
| FQDN alterations | `names altered` | `names` guesses were made from, `no_guesses` (names the settings gave none for), `guesses` DNS was asked about, `resolved` (the guesses that exist, stored and sent on) |
| Each search scraper (DNSHistory, RapidDNS) | `searches scraped` | searches `with_names` in scope, with `no_names`, `not_served` (the first page was refused or failed), `pages` served, `names` in scope found |
| GitHub-IPVerse | `autonomous system prefixes fetched` | `answered`, `not_served`, `netblocks` read |
| PeeringDB | `autonomous systems looked up` | `operators` stored, `not_listed`, `no_answer`, `no_operator` (the network's organization could not be read or stored), `other_networks` of the operators stored |

The plugin's name is in the line's `plugin` group, so one message serves
every plugin of a kind.

A reputation list that cannot be downloaded is logged as a warning,
`reputation list download failed`, with `list`, `error`, `earlier_copy`
(whether ranges read before are still in use) and `retry_after`. The list
is then left alone for that long (`retryAfter`, ten minutes): every address
and netblock is checked against the lists, and without the wait each of
them asked for the list again.

## A probe whose name was not resolved

A probe of a name dials `name:port`, and the dialer looks the name up
within its own timeout (`net.Dialer.Timeout` covers the lookup and the
connection). A lookup that fails or runs out of time ends the probe before
any connection is tried, and its error is a dial error, so it was counted
as `no_answer`, the outcome of a port a firewall drops: a slow resolver
looked like a host that is not there. `ProbeOutcome` now tells it apart
(`et.ProbeUnresolved`, a `*net.DNSError` anywhere in the error): the
`shared network use: probes` lines count it as `unresolved`, and
`RecordProbe` logs each one as `probe target was not resolved` with the
source, the target, the error and how long it took, as it logs a probe
that timed out after connecting. How long probes waited at the probe gate
before they were sent is in the `rate limit waits` lines, by level
(`probe gate domain`, `probe gate name`, `probe gate address`); only a
probe of a name takes the domain level.

## A DNS question that was not answered

The session's `shared network use` line counts its DNS questions by how
they ended: `dns_answered`, `dns_no_record`, `dns_no_answer` and
`dns_failed`. Each attempt is counted, and a question that fails is asked
up to five times (`queryAttempts`), each time of the next resolver.

- `dns_no_answer`: no answer came within the wait of one second
  (`queryTimeout`, which the resolvers give up on within a quarter more), or
  the question could not be sent. Many of these say the resolvers are slow
  or out of reach, or the wait is too short.
- `dns_failed`: the resolver answered with an error, such as SERVFAIL or
  REFUSED. These say something of the name's zone or of the resolver, and a
  longer wait does not change them.

The two were one count, `dns_failed`, when the wait was 250 milliseconds
and the attempts were ten, so a count from before the change holds both.

## A data source that denied a key

A source that answers 401 or 403 to a request carrying a key gives the
plugin an answer with nothing in it, which the plugin cannot tell from a
source with no results. The source pacer sees every data source request
(`internal/net/pacer`), so it tells the two apart: a request is
`credentialed` when it has an Authorization header, or a header or query
parameter whose name ends in `key` or `token`.

- `data source denied a request that carried credentials; check its API
  key` (warning, engine log, with `host`, `path` and `status`): once for a
  host, and again only after the host has accepted a credential
  (`Pacer.denial`). The query is never logged.
- `shared network use: credentials denied` (warning, in the session's
  network use, every ten minutes and when the session ends, with `source`
  and `requests`): each source that denied the session, counted through
  `Pacer.OnDenied` into `et.NetUsage.Denied`.

The Crawl client is wrapped with `Pacer.PageTransport`, which reports
neither: a page's address carries whatever the site wrote in it, a token
included, and a 403 there says nothing about a key of ours. A 401 or 403
without a credential is logged like any failed request (`data source
request failed`).

## Event outcomes and requests put off

An event leaves the pipeline as soon as every handler position has had it,
whether or not a handler did any work: a handler the transformations do not
call for, or whose reach keeps the asset back, returns at once, and so does
every handler once the session has ended. `handleElement`
(`engine/registry/pipelines.go`) counts what became of each event at each
plugin in the session's `et.EventTally`, carried in the session's context
like `et.NetUsage`: `ran`, `failed`, `skipped`, `held`, `parked`, `put_off`,
`retried`, `gave_up` and `ended`.

- `event outcomes` (info, engine log every ten minutes as `event outcomes so
  far`, and the session's log when it ends): every plugin's counts together,
  leaving out the zeros.
- `event outcomes: by plugin`: one line for each plugin with anything but
  `ran` and `skipped`, the most such events first.
- `event outcomes: requests put off`: each data source host that put the
  session's requests off, with `requests` (`Pacer.OnPutOff` into
  `EventTally.PutOffAt`).

The data source clients (General, Crawl and Bulk, and
`amasshttp.SourceClient`) have no `Timeout`: `Pacer.TransportWithin` gives a
request its time once its wait for the source's turn is over, so a request
never runs out of time while it waits (a client `Timeout` counted the wait,
and a request queued behind a slowed source gave up unsent and unlogged). A
request whose turn is more than `maxWait` (five minutes) away, or would come
after its own deadline, or whose host's breaker is open, is put off at once:
it fails with a `*pacer.PutOff` (wrapping `pacer.ErrSlowed` or
`pacer.ErrUnavailable`) saying from when the host can be asked, and takes no
turn. Put-off requests are logged once in five minutes for a host and
reason (`data source requests put off until their turn is nearer`, info);
a pause is logged when it begins (`data source refusing requests; pausing
it`).

Most plugins drop a request's error, so the handler call learns of it
through its context: `callHandler` (`engine/registry/putoff.go`) calls the
handler with its session wrapped so that `Ctx()` carries
`pacer.WithNotice`, and a call any of whose requests were put off is made
again for the same event once the source can be asked (`retryPutOff`): at
least 30 seconds and at most an hour later, up to three times, the wait
counting as the session's background work, released at once if the session
ends. Work put off by other means can tell the call with `pacer.Notify`.

## Horizontal discovery

The collectors that ask about an organization (the certificate search and
Wikidata) log every lookup with what it found or why it failed, and the
scored expansion logs how many candidates each organization has, which were
added, and why each of the others was not.
The lines and their attributes are in
[HORIZONTAL_DISCOVERY.md](HORIZONTAL_DISCOVERY.md).
