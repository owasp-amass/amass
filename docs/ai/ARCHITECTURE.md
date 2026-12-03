# Implementation notes, OAM semantics and follow-up patches

## Package layout

Only what can use a model lives under `internal/ai`. The graph view, the
lenses, review and the semantics data run during ordinary enumerations and
from `amass lens` and `amass review` with no model configured, so they live
outside it and never import it (a test in `internal/graph` checks this).
A package imports only those above it in its list:

| Package | Holds |
| --- | --- |
| `internal/semantics` | The data files (relation semantics, vocabularies, lens rules, fingerprints) and their loaders. New behavior is added here as data, not code. |
| `internal/graph` | The read-only view of the Asset Database: `Asset`, `Relation`, the `Graph` interface and its bounded readers, the schema and semantics catalogs, organization aliases, naming helpers. |
| `internal/lens` | Lenses computed in Go: vendors, family, corporate group, group vendors, services, network infrastructure, duplicates, identity, person-named organizations, ownership gaps and signals. |
| `internal/review` | The proposal journal, evidence bundles, automatic attribution, rechecks, and the code that applies accepted ownership, merges, identity corrections and removals. |
| `internal/collect` | Enumeration plans (passive and active) for an exact scope, the engine sessions that run them and their supervision, and data source credential status and storage. |
| `internal/graph/oamrepo` | `graph.Graph` over Amass's asset database (SQLite, Postgres and Neo4j) and the writers review uses. |
| `internal/lens/cli` | `amass lens` and `amass review`. |
| `internal/graph/graphtest` | In-memory graphs and fixtures shared by the tests; imported only by tests. |

| Under `internal/ai` (may use a model) | Holds |
| --- | --- |
| `internal/ai/llm` | Model providers (Anthropic, Ollama), structured output, tool specifications and usage metering. |
| `internal/ai/classify` | Trained evidence classifiers and their training. |
| `internal/ai` | Question planning and adaptive investigation: the `Agent`, query compilation, guided search, routing, narratives, the answer kinds that dispatch to the lenses, and training the ownership model that may decide automatic attribution. |
| `internal/ai/mcp` | The MCP server: read-only tools and prompts, and, with the operator token, the tools that start enumerations, review proposals and manage data sources. |
| `internal/ai/cli` | `amass ai`, which still runs the lens and review commands by their old names, with a note. |

New work goes in the package its job belongs to. A new lens goes in
`internal/lens` with its rules in `internal/semantics`; one answered from its
subject alone is registered in `lens.SubjectLenses`, which makes it an
`amass lens` command and an answer kind for questions with no other wiring.
A new kind of proposal goes in `internal/review` and a new model provider in
`internal/ai/llm`. Engine plugins that collect data for the lenses stay
under `engine/plugins`.

## Module integration

The graph, lens and review packages depend on no model. The `graph.Graph`
interface is implemented by `internal/graph/oamrepo.Adapter`, which uses actual
`repository.Repository` methods:

- `FindEntityById(ctx, id)`
- `FindEntitiesByType(ctx, atype, since, limit)`
- `IncomingEdges(ctx, entity, since, labels...)`
- `OutgoingEdges(ctx, entity, since, labels...)`
- `FindEntityTags(ctx, entity, since, names...)`
- `FindEdgeTags(ctx, edge, since, names...)`

The existing Amass `tools.OpenGraphDatabase(cfg)` is used to open the configured
database, exactly as the `assoc` subcommand does. This avoids a forked database
schema. `oam.ValidRelationship(...)` checks that a proposed edge label is
allowed by the taxonomy. **No automatic edge insertion is implemented.**

## Tool and model flow

1. Agent receives question; issues model request with a small set of typed tools.
2. Model requests one or more tool calls.
3. ToolRunner validates arguments and executes the repository adapter.
4. Tool results return ID-indexed evidence under output-size limits.
5. The model summarizes, optionally using Mermaid or Markdown tables.
6. CLI returns the answer and complete JSON tool observations.

LLMs can hallucinate in final prose. Review observations, and add a strict
citation verifier before using this for automated decisions.

## Inference flow

1. Deterministic candidates from normalized names (initial implementation).
2. Re-hydrate all submitted IDs and tags from the actual Asset Database.
3. Filter predicates through OAM `ValidRelationship`.
4. Model proposes a structured relation and lists exact evidence IDs.
5. Validate endpoint IDs, taxonomy and at least two distinct SourceProperty
   values drawn from retrieved tags.
6. Append proposal to a local journal. Human review is a separate action.

The model confidence value is **not calibrated** and should not be interpreted
as an empirical probability. A future assessor can use held-out labeled
examples to calibrate scores and thresholds.

The initial selector is a proof of integration, not a general purpose
entity-resolution algorithm. Subsidiary inference may require legal registry
records; duplicate or near-identical names alone are weak evidence. OAM
currently supports `Organization -> subsidiary -> Organization` and
`Organization -> org_unit -> Organization`. An alias/same-as concept should be
modeled explicitly, likely in a separate entity-resolution schema, rather than
misusing `subsidiary`.

## Production changes recommended in asset-db

`repository.Repository` currently has no pagination/limit arguments for
`IncomingEdges` or `OutgoingEdges`. Add new **additive** methods rather than
breaking current implementations:

```go
// Example proposed API, not yet implemented in asset-db.
type EdgePager interface {
    IncomingEdgesPage(ctx context.Context, id string, since time.Time,
        labels []string, cursor string, pageSize int) (edges []*types.Edge, next string, err error)
    OutgoingEdgesPage(ctx context.Context, id string, since time.Time,
        labels []string, cursor string, pageSize int) (edges []*types.Edge, next string, err error)
}
```

Implement consistent indexed keyset pagination in SQLite and PostgreSQL;
apply database statement timeouts, cancellation, row/byte budgets, and
transaction/snapshot semantics. Consider adding a safe `FindPaths` API for
bidirectional search and a query-plan cost estimator.

## Security work before deployment

- Authorize every query against the user's allowed root Organizations, and
  enforce authorized traversal **on every visited node**, not just the start.
- Gate external model egress with explicit consent and data redaction.
- Use a reviewed prompt-injection defense and contextual evidence boundaries.
- Add per-session token and cost budgets and concurrent-work admission control.
- Add independent evidence-source IDs based on source records, not user text.
- Avoid logging unredacted data returned by model calls or graph tools.
- Add journal signing/transactions or persistent database tables for concurrent
  multi-process writers and tamper-evident review history.
- Add actual event-to-candidate queue integration with idempotent work keys,
  backpressure, retries, and deadlines outside the collection hot path.
- Test the MCP server against current MCP clients. The MCP Go SDK
  (v1.7.0) negotiates protocol versions up to 2026-07-28.

## Evaluation

Add a curated synthetic and real-world (properly licensed) OAM corpus with
positive and negative attribution examples, and run tests for:
independent source counting; shared-CDN false positives; cross-tenant traversal;
malicious TXT records; huge fan-out; stale evidence; long model responses;
model tool-call loops; resource cancellation; and result truncation.

## Sources on assets and relations

Every relation a plugin stores carries the plugin's source
(`support.Relate`), and so does every asset the plugin creates or finds
again (`support.CreateAsset`, or `support.AddSource` for an asset it
already holds): an asset that several sources found carries each of
them, with the time each last saw it. Findings handed to
`support.ProcessAssetsWithSource` tag the asset they lead to as well as
the relation, so a plugin that reports through findings needs no call of
its own. Code that only reads must not create an asset to look it up
(`org.storedFQDN`): nothing found it there, so it would carry no source.

`support.CreateAsset(ctx, sess, asset, src)` stores an asset with its
source in one call, and is the only way plugin code stores an asset. With
a repository that has `repository.AssetPropertyWriter` (PostgreSQL and
SQLite), the source is written while the asset is read back, so the
plugin waits about as long as for the asset alone and not for two writes
one after the other. An asset the session stored with the same source and
the same content within `writtenFor` (four and a half minutes, inside the
database's own five-minute window in which such a write changes nothing)
is not written at all: the session's write cache keeps the entity that
write returned and a digest of the content (`noteAsset`, `contentSum`),
and `CreateAsset` returns the entity. With other content it takes the
two-step path, where the source is found written and is not written again.
The cache answers for no organization or person (a merge deletes those
without the session that stored them knowing), no service (its content is
a whole page) and no content over 64 KiB, and an entity the session
deletes is dropped from it (`forgetEntity`). Helpers that create an asset
for their caller
take the caller's source and pass it on (`support.CreateServiceAsset`,
`support.CreateCertificateChain`, `org.CreateOrgAsset`).
`TestPluginsStoreAssetsWithTheirSource` in `engine/plugins/support` reads
every plugin source file and fails on a call to the repository's
`CreateAsset` anywhere but in the helper itself.

## Reading the far ends of edges

A plugin that holds a list of edges and needs the entity at the far end of
each ranges over `amassdb.EachEdgeEnd(ctx, db, edges, in)`
(`internal/db/batch.go`), which yields each edge with its entity (the
source when `in` is true) and reads the entities a hundred at a time as
the loop advances. A loop over many edges costs a hundredth of the reads,
and one that stops at its first match reads one batch and not the rest.
An edge whose end cannot be read is left out, so the entity is never nil.
A condition that decides which ends are needed comes first: filter the
edges, then range over what is left (`unvisited` in
`support/org/find.go`, the port relations in the HTTP probes). Code that
uses every end, or does slow work for each, reads them before the loop
with `amassdb.EdgeEnds`, and a list of IDs with `amassdb.EntitiesByIds`.
`TestPluginsDoNotReadOneEntityForEachTurnOfALoop` in
`engine/plugins/support` reads every plugin source file and fails on a
`FindEntityById` call inside a loop; the one function allowed to is listed
there with its reason.

## Guessed names

A name a plugin made up (the alterations of a known name) is stored only
when DNS has it. The plugin asks first with `support.NameExists(ctx,
name)`: one question through the session's resolvers (the resolve
package's pool) for a name that does not exist, an address or an alias for
one that does, and no for a name that only a wildcard answers for. An
alias of a name that does not exist counts as existing, so a dangling
alias is still found. The guesses that exist are then stored with the
plugin's source and dispatched like any other name. Before December 2026
every guess was stored and dispatched, several hundred for each known name
with the default settings, and the ones that did not exist stayed in the
database.

The search scrapers (`engine/plugins/scrape`) are one type, `search`, with
a constructor per site in a file of its own: a site is a name, an address
format, a place among the handlers, a number of pages, a rate and a
confidence. A failed write or a wait is attributed to the plugin function
that made it, so the five sites share those labels (`scrape.(*search)…`,
`scrape.fetchPage`).

Until December 2026 about a third of the places that create an asset
tagged only the relation that led to it (DNS record targets, names read
from certificates, URLs and registration records, contact records).
Those assets showed none of the sources that found them, and one read
that relied on an asset's own tag never found its record (the WHOIS
registration, see [HORIZONTAL_DISCOVERY.md](HORIZONTAL_DISCOVERY.md)).
