# MCP investigation tools

Both MCP servers (`amass ai mcp` over stdio and `amass-mcp-http`) list two
tools next to the read-only graph tools. A client that only starts local
commands can also reach the HTTP server through `amass-mcp -relay <url>`
(see [Stdio relay](#stdio-relay)), which is how the Compose stack connects
Claude Desktop. They let an MCP client, which is
itself the model, use the answer kinds and the evidence checks directly.

## investigate

Runs a structured question and returns the computed answer with numbered
evidence. Arguments:

| Field | Meaning |
| --- | --- |
| `subject` | The starting asset: an indexed selector (`{"type":"FQDN","field":"name","value":"example.com"}`) or an Organization name |
| `answer` | `hierarchy`, `controlled`, `third_party`, `table`, `ownership_gaps`, `family`, `org_group`, `services`, `network`, `dangling_dns`, `changes`, `certificates`, `domains`, `email`, `exposure`, `concentration`, `coverage`, `geography`, `group_vendors`, `route` or `paths` |
| `target_types` | Asset types to list; a table's single row type; a route's last hop type |
| `columns` | Table columns: `{"type":"IPAddress","role":""}`, `{"type":"Organization","role":"controller"}` |
| `hops` | Route hops: `{"direction","label","relation_type","destination_type"}`, up to 3 |
| `purpose` | `connected` (default) or `ultimate_parent` for paths |
| `max_assets` | An optional limit on the assets a lens reads, for a quick, partial answer marked incomplete; by default a lens reads the whole footprint, bounded only by time |
| `owner_steps` | How many assets the search for an asset's owner visits before giving up (default 100); it stops at the nearest organization, so raise it only when assets are reported with no owner |
| `owner_depth` | How many levels the search for the subject's own owner climbs (default 8) |

The tool description, the answer enum and the controllable row types are
generated from the OAM catalog, the answer-kind registry and the semantics
table. `paths` needs a model configured on the Amass side; every other kind
runs without one.

The result holds `investigation_id`, the query description, the answer
kind, the computed answer, `evidence` (`E1: FQDN www.example.com
--dns_record--> IPAddress 192.0.2.1 (sources: ...)`, up to 200 items),
`incomplete`, and the structured vendors, family members, group members or table rows.

## verify_citations

`{"investigation_id": "...", "text": "..."}` checks the client's prose
against that investigation's evidence with the same rules as `-narrate`
(see `CITATIONS.md`) and returns `verified`, `problems`, the cited items and
`checked`, which says what `verified` covers: citations and the ties between
the assets a sentence names, not whether an item bears out a date, a count or
a judgment. The last 64 investigations are kept in memory.

## Example

```json
{"name": "investigate", "arguments": {
  "subject": {"type": "Organization", "name": "OWASP Foundation"},
  "answer": "table", "target_types": ["URL"],
  "columns": [{"type": "IPAddress", "role": ""}, {"type": "Organization", "role": "controller"}]}}
```

The client writes its summary citing `[E#]` items and calls
`verify_citations` before presenting it.

## Instructions and prompts

At connection both servers send instructions that tell the assistant what
the database holds, to prefer `investigate`, to cite evidence and verify its
prose, and that nothing is written or collected. With the catalog loaded
they also offer one prompt per answer kind answered from a subject alone
(`amass_exposure`, `amass_email`, `amass_family`, ...; generated from the
answer-kind registry, so a new subject lens gets a prompt), and
`amass_attack_surface_overview`, which asks for several kinds at once.
Each takes one `subject` argument, a domain or an organization's name, and
expands into the investigate calls to make. Clients that show MCP prompts
as commands (Claude Code, VS Code, Gemini CLI and others) list them by
name.

## visualize

The subject is any stored asset: its ID, a domain, an organization's name,
or any text an asset's searchable fields hold (a person's name, a street
address, a phone number). When the text matches several assets, the tool
lists up to ten to choose from, by ID. A subject that is neither a domain nor
an organization is drawn with the assets next to it (`view` `neighbors`; the
first 40, the rest left to the explorer); the views below draw a domain or
an organization.

`{"subject": "example.com"}` (or an organization's name) draws what the
subject controls, from the controlled-assets lens: a Mermaid diagram of
asset types with counts and the relations between them, and every asset as
well when there are at most 40. Drawings cover up to 3,000 assets: a
footprint with more is searched up to 15,000 and the drawing takes its
assets in turn from each type (`lens.BalanceMatches`), so a site's many URLs do
not leave out its addresses and services, and the answer says it was cut.

`{"subject": "example.com", "view": "correlation"}` draws the horizontal
correlation of the subject's organization (an organization named, or the
registrant organization of a domain, which is then taken as its own): the
organization, and its domains in rings: in scope, admitted by the scored
scope expansion, left for review (with the domains the related lens
finds that no run has weighed yet) and rejected or retracted. Each domain
is tied to the organization by one edge per signal that found it; a domain
in scope by one `own domain` edge, since it matches the organization's own
signals (its analytics ID, its favicon) by being its own. The
rings come from the review journal's scope expansions; without a journal
the view draws the lens's domains only, and says so. The Mermaid diagram
has one box per ring and one arrow per signal.

`{"subject": "example.com", "view": "infrastructure"}` draws where the
subject's names are hosted, from the network lens: the subject on top, then
its names, the aliases they follow (CNAME), the addresses they resolve to,
the networks holding those, the autonomous systems announcing them and the
stored organizations holding the networks (the subject's own for its own
space; a party no stored organization stands for is not drawn). Each node
below the subject is colored by the party hosting it; crawled URLs and the
rest of the footprint are left out. The Mermaid diagram has the subject and
one box per stored organization hosting its names (its own for its own
space), with its names and networks; a party no stored organization stands
for gets no box.

From the HTTP server, when `AMASS_MCP_PUBLIC_URL` is set, the tool also
returns a link (valid for eight hours, served on localhost) and the
drawing's files:

| Link | What it serves |
| --- | --- |
| `interactive_url` | The graph explorer, starting at the subject and opened on the view drawn: the footprint fills the window with what the subject controls, the correlation adds its organization's related domains by ring, the infrastructure fills it with where its names are hosted, in layers (below) |
| `downloads.graph_json` | `{"nodes", "links"}` with colors, rings, scores, layers, hosting parties and signals, for any client to draw |
| `downloads.cytoscape` | Cytoscape JSON (`.cyjs`) |
| `downloads.graphml` | GraphML, for yEd, Cytoscape, Gephi and NetworkX |
| `downloads.dot` | Graphviz DOT, for `dot -Tsvg` or `sfdp -Tpng` |
| `downloads.gexf` | GEXF, for Gephi |

The explorer shows every view from one link, so an assistant gives one
link per answer rather than one for each view; the explorer's File menu
also exports what its window shows, in the same formats.

`amass viz` (internal/viz/cli) gets the same link from the command line: it
connects to the HTTP server as an MCP client (`AMASS_MCP_URL`, default
`http://127.0.0.1:18090/mcp`, with `AMASS_MCP_TOKEN`, or
`AMASS_MCP_OPERATOR_TOKEN` with `-operator`), calls `visualize` and prints
`interactive_url`. A subject naming several assets lists the candidates.

### The explorer

Owners and hosts: an asset's owners are found by lens.OwnersOf (the owner
walk); an address or block with none, in a cloud provider's published
ranges (Netblock --provider--> Organization), is given the provider as the
holder of its address space (AssetOwner.Basis provider_range), never the
names hosted there. One with no owner at all, inside a wider stored block
whose owner is known, is given that block's owners (Basis covering_block,
the witness path starting with an `inside` step; the narrowest such block,
looked up by cidr at the prefix lengths registries allocate, at most 50
searches per call), but only when lens.ownRecord finds nothing narrower:
its blocks carry no registration edge and were answered by the registry
(last_monitored RDAP or RDAP-Owner-Pass). A registration naming nobody
(perhaps a customer's) or a block never answered borrows no owner;
HostingOf then lists the wider block's holder as holding the address space,
with Missing saying which. The engine's RDAP plugin fills the gaps at the end of a
run: engine/plugins/api/rdap/owners.go looks up the registrations of the
domains (apexes out of scope), netblocks and AS numbers stored that run with
none, and a failed lookup is logged and not marked as looked up. An asset's
details add lens.HostingOf: who hosts or runs
it (the owners of the addresses it resolves into or listens on, and of the
AS announcing them), and, with no owner, what is missing and the
registration lookup that would name one (OwnerLookup: domain, netblock or
asn).


The "Look up the owner" button (explore_lookup.go, POST /api/lookup with
{"id"}, for a link drawn through the operator's connection, the same
access as deciding proposals; GET /api/review says can_look_up) runs
collect.Manager.LookupOwner on the asset's Hosting.Lookup: a session of
its own with no scope, joining no job, passive, marked owner_lookup
(config.OwnerLookup; the RDAP plugin then runs no owner pass), whose only
transformations are the RDAP ones (Netblock, AutonomousSystem and FQDN to
RDAP, the three record types to RDAP and to the record targets; for a bare
address also IPAddress to BGP.Tools, Team-Cymru and IP-Netblock), each
reach any and ttl one minute, with WHOIS, Wikidata, SchemaOrg and
Horizontals turned off on the record types. It waits until the session's
work is done (two polls in a row; two minutes at most), ends it, and
answers with the asset's details read again.

The explorer never draws the whole graph. Its window can also be filled,
from an asset's details or the Go menu (of the selected asset, or the
focus; a key over the drawing gives the view's note and, for hosting, its
parties), with
what the asset controls, the
footprint view's assets: the drawing keeps only the pinned assets, and
travelling goes on from there; the page's address keeps the choice. It
can be filled instead with where the asset's names are hosted, the
infrastructure view's assets: they are laid out in layers (the subject, its
names, aliases, addresses, networks, autonomous systems and the stored
organizations holding the networks), with a legend of the parties hosting
them (colouring by party is a choice in that key; assets are coloured by
type unless it is chosen). A party no stored organization stands for (one
known only by a registration's name or a domain, addresses with no recorded
owner, reserved addresses) is never drawn as an organization: the path ends
where the data does, and the party only colours what it hosts. The
subject's own space is held by its own organization (the subject, or its
one owner), never by a stand-in. A name the database holds no single asset
for is drawn faintly. The layers are a layout of their own, for any window. The
correlation overlay adds the domains of the focus's organization, each
haloed by its ring (in scope, admitted by scope expansion, left for review,
rejected or retracted) and tied to the organization by a dashed line for
each signal that found it; a domain the database does not hold yet is drawn
faintly. With the radial layout, the rings are drawn around the
organization. The Signals window (View > Overlays) overlays any of the three
families of signals for the focus's organization: the assets not yet
attributed that signals tie to it (the ownership-gap lens), its related
domains (the correlation, as above) and its related networks. Each finding
is haloed by its decision (proposed, for review or weak; the domain's ring;
to add to scope or for review), each signal is a purple dashed line from
the organization (thicker when strong, faint when it counts only as
supporting, red and dotted when negative), and the stored relations the
signals rest on are drawn in purple (a switch leaves them out). Clicking a
signal shows what the catalog says of it (what it finds, why it counts, what
stops it from misfiring, when it can still mislead, who asserts it), how it
counts here, the relations it rests on (each selectable, and all lit up
together on request) and the finding's decision, score, signals and notes;
an asset's details list the findings it is part of. The review window (Window menu, or r) draws the proposals awaiting
a decision as amber dashed lines joining the assets each is about (a loop
for one about a single asset), and lists them by kind, the most pressing
first; clicking one, on the drawing or in the list, or moving to it with j
and k, shows it in full, as the user is shown it to decide. The window
floats over the drawing and is moved by its bar (where it was left is kept
in the browser), and a and x press the shown proposal's own Approve or
Reject, so they ask what those ask.
An explorer opened through the operator's connection (VizLinks.Operator set,
the link drawn with review on) also decides them: Approve or Reject on a
proposal, or several ticked in the list (at most 100), asks the approval
page's question for each (`/api/confirm`), and the user's Confirm posts them
as JSON (`/api/decide`, refused from another origin or as a form), decided
as review_proposal decides them, recorded as `mcp:explorer (confirmed in
the explorer)`. The answer names every proposal decided (a name's others
too) and the assets they were about, still stored or not; the explorer
takes away those no longer stored, draws the relations the decisions wrote
and lights what changed. A link drawn through a read-only connection says
why it cannot decide (`/api/review`). Retracting stays with amass review
and review_proposal. The name-kind classifier (ai.NameKindKind) is part of
the review window: `/api/review` gives its status (model, people's
decisions on hand, how many it needs, whether classifier_applies lets it
decide), each pending name proposal carries its answer as advice
(ai.NameKindPendingAnswers), POST `/api/train` trains it as `amass ai train
-kind name_kind` does, and POST `/api/classify_names` has it decide the
pending names it is sure of when classifier_applies is on, recorded as
review.ClassifierReviewer (never a label), as `amass ai decide-names` does. Its Time section rings in cyan what was first stored
since a day, a week, 30 days or a date, and fades what was not seen since
then (assets carry when they were first stored and last seen). The owners
can dim what the focus's organization does not own, and the Grouped by
owner layout gathers each owner's assets around it, an island per owner. An
overview map in the corner shows the whole drawing and the part in view
(click or drag on it to move there; m or its button hides it), with how
many of the database's assets are drawn. The Attack paths section plans the focus's attack paths
from what the lenses found, lists them (most likely first, with a fix list
of what breaks the most), and draws the chosen one as red arrows from the
subject through the assets each step uses to a star where it ends; clicking
an arrow shows the step in plain language, its ATT&CK techniques (linked to
MITRE's pages), what it rests on, how to break it and when it can be wrong. The overlay follows the focus, and the address keeps it. It starts at one asset, brings in
its neighbours a page at a time (double-click an asset, or choose a
relation in its details), and lets the assets touched longest ago leave once
the drawing limit is reached (800 by default, at most 5,000; the focus, the
selected asset and pinned assets stay). An asset with more than 40
neighbours has them summarised: the types with eight or fewer are drawn, and
each other type is a group, a dashed bubble such as "212 URL" that brings in
50 more each time it is double-clicked, so one asset's thousands of names
never flood the window. A group can also be looked inside (click it, then
Look inside): the drawing is set aside and the group's assets are drawn one
by one around the asset they are linked to, 100 at a time with previous and
next; each can be opened for its details and chosen to bring out
(double-click, or from its details). Leaving (or Esc) puts the drawing back
as it was, with the chosen assets brought out beside the group, which then
counts the rest; making one of them the focus leaves too. What an asset brought in (and what those
brought in after them, with its groups) can be put away again from its
details, or by Shift-double-clicking it; the focus and pinned assets stay. Clicking a relation (in 2D or 3D) shows
its details too: the assets it joins (each a link to its own details), its
own fields (such as a port relation's port and protocol), when it was first
stored and last seen, who recorded it and the evidence, every field of each
piece of evidence shown. A correlation signal shows the domain's ring, score
and all its signals; a relation the hosting view drew says what it stands
for. Past 1,200 relations they are drawn as plain lines.
The panel lists every asset type with how many are drawn and stored, a box
to show or hide it, and a button that brings in the selected asset's
neighbours of that type (with how many are not drawn yet); hovering an
asset says what clicking and double-clicking it do. Arrows over the drawing
(and the arrow keys) pan it, beside zoom, fit and centre buttons, in 2D and 3D alike
(in 3D, dragging turns the camera). Its panel lists every Open Asset Model asset
type and relation label with how many the database holds (types not yet
stored are listed too), to show or hide; the header says how much of the
graph is shown. Each asset's details give its properties, the evidence for
it and the sources that recorded it, its relationships by label and
direction, and who owns it, with the relationships that lead to the owner;
assets are outlined in their owner's colour, with a legend of owners, and
a registration privacy service is marked as such. A search finds any asset
by its fields. The trail, the pinned assets, the layout (force-directed,
hierarchy, or radial around the focus) and the filters are kept in the
page's address, so a view can be reopened. Each asset type has its own
colour, the same as in every Amass drawing (the summary request gives them),
shaded, and its own shape, an asset grows with how much of the window it joins, and
hovering an asset lights it and its neighbours. The header switches between
2D and 3D (the same window in three dimensions: click an asset for its
details, right-click it to bring in its neighbours; the library is loaded
when 3D is first chosen), between light and dark colours (Auto follows the
system), and hides the panel or the details to give the graph the window;
the panel's sections fold.
The menu bar holds what is set once or acted on, so the panel keeps only
the filters (asset types, relations, owners, signals, attack paths and
time): File exports what the window shows as a file for Gephi, Cytoscape,
yEd, Graphviz or NetworkX and copies the view's link; View has 2D or 3D,
the colour scheme, the layout, the drawing limit and whether what is
around the selection is named whatever the zoom (kept in the browser);
Chart draws each chart; Go goes back to the last focus, draws a whole
view, and lists the trail and the pinned assets; Window opens the review
window and shows or hides the panes; Help has the help and the keys.
Alt and a menu's letter opens it, the arrows move in it, and single keys
switch 2D and 3D (d), the labels (l), the review window (r), the panes
([ and ]) and go back (b).
The page and its graph libraries (Cytoscape.js, and 3d-force-graph for 3D)
are served by Amass, and it asks only that server for data. The libraries'
releases are pinned in `internal/viz/explorer/package.json`, which
Dependabot watches; a proposed update fails the tests until
`go generate ./internal/viz/...` has copied the new release in (with the
licences of everything it bundles, in `LICENSES.txt`):

| Request | Answers |
| --- | --- |
| `GET <link>/api/start` | The asset the link was made for |
| `GET <link>/api/summary` | Every asset type and relation label, counted (`exact` false when the database cannot count: assets are then "at least"), and each type's colour |
| `GET <link>/api/neighbors?id=&direction=&types=&labels=&offset=&limit=` | A page (up to 500) of an asset's neighbours and the relations to them, with every neighbour counted by type and label; at most 5,000 relations are read in each direction |
| `GET <link>/api/asset?id=` | An asset's properties, evidence, sources, relation counts and owner; for an organization that operates networks, its registrant group (`lens.RegistrantGroupOf`) |
| `GET <link>/api/relation?id=&from=&label=` | A relation's two ends, its own fields, when it was first stored and last seen, and its evidence and sources (found among the relations with its label leaving `from`) |
| `GET <link>/api/owners?ids=` | The owners of up to 200 assets, each with the path to it |
| `GET <link>/api/search?q=&types=` | Up to 50 assets whose searchable fields hold the text, or the asset with that ID |
| `GET <link>/api/signals?id=&family=` | One family of signals for the asset's organization (the organization itself, or a domain's): `ownership` (assets not yet attributed that signals tie to it, each proposed, for review or weak), `domains` (its related domains, by ring) or `networks` (its related netblocks and autonomous systems, each to add to scope or for review). Each finding has its decision, score, signals (with why a strong one counts as supporting), notes, and the stored assets and relations its signals rest on; up to 300 findings |
| `GET <link>/api/attack_paths?id=` | The attack paths of an organization or a domain (ATTACK_PATHS_DESIGN.md): the steps its lens findings support, the paths they make (ranked, up to 50), the fixes that break the most paths, and how each of the thirteen lenses read; plan only, it tests nothing |
| `GET <link>/api/proposals` | The proposals awaiting a decision whose assets are all still stored, each with its kind and the assets it is about, counted by kind; up to 300 |
| `GET <link>/api/proposal?id=` | One proposal in full, as the user is shown it to decide, with what approving and declining do (read only: deciding is done through the assistant's approval links or `amass review`) |
| `GET <link>/api/signal_catalog` | Every signal of the three families: what it finds, why it counts, its guards, when it can mislead, who asserts it, its strength and weight |
| `GET <link>/api/correlation?id=` | The correlation of the asset's organization (the organization itself, or a domain's), as the correlation view finds it: up to 1,000 domains, each with its ring, score, the signals that found it and its stored asset when there is one |
| `GET <link>/api/infrastructure?id=` | Where the asset's names are hosted, as the infrastructure view finds it: up to 3,000 names, aliases, addresses, networks, autonomous systems and hosting parties, each in its layer with the party hosting it, matched to the stored asset when there is one, and the links between them |
| `POST <link>/api/export` | What the explorer shows (the assets and relations its filters show, with their rings, layers, hosting parties and owners), written as GraphML, GEXF, Graphviz DOT, Cytoscape JSON or graph JSON; posted only from the page's own origin |
| `GET <link>/api/footprint?id=&limit=` | What an asset controls, from the controlled-assets lens: up to `limit` assets (default 1,500, at most 3,000), taken in turn from each type out of up to five times as many found, and the relations that put each in the footprint, with the lens's total and counts by type |

## plan_attack_paths

`{"subject": "example.com"}` (or an organization's name, or an asset's ID)
plans what an attacker could do with what Amass found
(ATTACK_PATHS_DESIGN.md, rules in ATTACK_RULES.md). It reads thirteen lenses
over the subject's footprint, so it can take a few minutes, and returns:

| Field | What it holds |
| --- | --- |
| `paths` | The ten most likely paths, each with its likelihood, where it ends, a one-line summary and its steps (rule, title, likelihood, ATT&CK techniques, what could happen, fix) |
| `fixes_that_break_the_most` | The five fixes that break the most paths |
| `mermaid` | The top three paths as a flowchart |
| `lenses_not_read`, `lenses_stopped_early` | The lenses that failed or stopped early, so a partial plan says so |
| `interactive_url` | The explorer with the paths drawn (from the HTTP server) |

`{"subject": "example.com", "path": 2}` gives one path in full: what each
step rests on, its findings and when it can be wrong. The plan only
describes: nothing is tested, probed or contacted, it gives no exploit
detail, and people are counted, never named.

The same plan is on the command line:

```
amass lens attack -d example.com
amass lens attack -org "Example Inc" -path 2
amass lens attack -d example.com -format json
```

## export_findings

`{"subject": "example.com"}` (or an organization's name, or an asset's ID)
gives the subject's findings as the records `amass export findings` writes
(EXPORT.md): the same plan is read, and `attack.Report.ExportFindings` makes
the records. It returns:

| Field | What it holds |
| --- | --- |
| `findings` | The records, most severe first (`export.MostSevere`), up to `limit` (default 100, at most 500) |
| `total`, `by_severity` | How many records there are at `min_severity` or above, and how many of each severity |
| `more` | How many records were not given, when `limit` left some out |
| `lenses_not_read`, `lenses_stopped_early` | The lenses that failed or stopped early |

`min_severity` (`high`, `medium`, `low` or `info`) leaves out the less
severe. The tool is read-only: it returns records to the assistant and sends
nothing to another system. Sending is the operator's, with
`amass export findings -to`, so that an assistant cannot move findings out
by a tool call.

## export_changes

`{"subject": "example.com", "since_days": 7}` gives what changed in what
the subject controls as the records `amass export changes` writes: the
changes lens is run keeping every change (`lens.WithEveryChange`), and
`lens.ChangesReport.ExportChanges` makes the records. It returns `changes`
(up to `limit`, default 100, at most 500), `total`, `by_change` (`new`,
`quiet`, `answer_changed`), `more`, and `partial`, `pages_cut` or
`nothing_quiet` when the lens stopped early, listed only the newest changed
pages, or no enumeration has seen the subject in that time. People and their
mail addresses are counted in one record for each kind of change and group,
never named. Like `export_findings`, it is read-only and sends nothing.

## export_inventory

`{"subject": "example.com", "kind": "certificate"}` gives the assets the
subject holds as the records `amass export inventory` writes:
`lens.FindInventory` gathers them and `InventoryReport.ExportAssets` makes
the records (EXPORT.md). It returns `assets` (up to `limit`, default 100, at
most 500), `total` (of the kind asked for, or of every kind), `by_kind`
(everything held, whatever kind was asked for), `more`, and `partial` when
the lens stopped early. `kind` is one of the twelve kinds of
`internal/inventory`. An asset known only through another (an address a
name points at that the subject does not hold) is not given. There is no
tool for `amass reconcile`: it compares with a file on the operator's
disk, or a system or an account read with the operator's credentials.

## export_stix

`{"subject": "example.com", "include": "assets", "tlp": "green"}` gives the
subject's assets and findings as the STIX 2.1 bundle `amass export stix`
writes (EXPORT.md): `lens.FindInventory`, asked for origins
(`lens.WithOrigins`), and `attack.Plan` give the records and `stix.Build`
makes the bundle. It returns `bundle` (its objects up to `limit`, default
100, at most 500), `total` and `by_type` (of the whole bundle), `more` when
the bundle was cut short and so is not whole, `empty` when nothing is held,
and `partial` when the inventory lens stopped early. `include` is `all`,
`assets` or `findings`; `tlp` is `white`, `clear`, `green`, `amber`,
`amber+strict`, `red` or `none`, and `amber` when not given. There is no
tool for `amass export sarif`: `export_findings` gives the same findings. It is read-only: adding a bundle to
a TAXII server is the operator's, with `amass export stix -to taxii`.

## export_targets, export_navigator, export_bloodhound, export_report, export_wordlist

The tools for what aims other tools at a subject
(`internal/ai/mcp/export_aim_tool.go`). Each gives the file the command
of the same name writes, made by the same code (`internal/aim`):

- `{"subject": "example.com", "format": "nmap"}` to `export_targets`
  gives the targets as a `list` (the default), an `nmap` XML file, a
  `burp` scope or a `zap` context. `include` names the kinds of target
  as `-include` does; `own`, `since_days` and `any_age` are `-own` and
  `-since` (`any_age` is `-since all`).
- `{"subject": "example.com"}` to `export_navigator` gives the ATT&CK
  Navigator layer.
- `{"subject": "example.com", "include": "assets"}` to
  `export_bloodhound` gives the BloodHound graph; it takes `own`,
  `since_days` and `any_age` too.
- `{"subject": "example.com", "include": "labels,paths"}` to
  `export_wordlist` gives the wordlist `amass export wordlist` writes
  (`aim.Wordlist`).
- `{"subject": "example.com", "tool": "sysreptor"}` to `export_report`
  gives the findings as a pentest report tool takes them: `sysreptor`
  (`aim.SysReptorFindings`) or `faraday` (`aim.FaradayReport`, the CSV).
  `min_severity` leaves out the less severe, and `summary_only` gives
  the summary alone, with `by_kind` (the findings counted by severity
  and title) and no file. It gives the file only:
  giving findings to the tool itself is the operator's, with
  `amass export sysreptor` or `faraday`, `-to` the tool and `-apply`.

The answer has two text parts: a JSON summary (`subject`, `holds`,
`file_name`, `bytes`, `scope`, and `left_out`, `notes` and `partial`
when there are any; a target list holding providers' addresses says how
many in `notes`), then the file exactly as the command writes it. A
file of more than `exportFileMost` bytes is not given at all, and the
summary says so in `too_large`: a part of an Nmap file or a graph is not
a file, and a part of a list would pass for the whole.

They are held to the engagement's scope file. An assistant cannot name
one: the tools take no scope argument and refuse an argument they do not
know. The scope is read for every call by the server's `Scope`
(`ConfiguredScope` of the configuration file that was loaded, through
`config.ExportScopeOf`), so a scope file changed while the server runs
holds the next answer, an engagement outside its dates refuses it, and a
scope that cannot be read is an error, never no scope. With none
configured, `scope` says that nothing limits the answer. There is still
no tool for `amass export alerts` or `tickets`.

## Configuration

Two read-only tools let the assistant read and check the Amass
configuration. The server runs no model of its own, so the assistant is
the one that drafts a configuration from what these return; writing it
needs operator mode (`apply_config`, below).

| Tool | What it does |
| --- | --- |
| `describe_config` | Returns the configuration schema (sections, and every field with its type, default, description and an example), the current configuration with data source credentials masked, and a commented template to start a new file from. `section` narrows it to seed, scope, options, transformations, datasources or ai. |
| `validate_config` | Checks a complete configuration draft with the real Amass loader and shows how it differs from the current one (credentials masked), without changing anything. |

Data source credentials never pass through the assistant: they are masked
in what `describe_config` returns and in every diff, and `apply_config`
refuses a draft that sets any. Keys are entered by the operator through
`add_data_source_key`.

A terminal user gets the same help from the locally configured model with
`amass ai config -question "..." -config <file>`, which shows the proposed
configuration and a masked diff and writes it only on approval (at the
prompt, or ahead of time with `-approve-config`).

## Operator mode

A server started with an operator configuration also offers tools that act:

| Tool | What it does |
| --- | --- |
| `plan_enumeration` | Shows what enumerating a target (domain, IP, CIDR or AS number) would do, passive or active: scope, methods, effects and the `plan_id`. `also` adds up to 25 more targets to the same run (such as the organization's netblocks and AS, each held to the same rules), `expand` allows scope expansion as far as the configuration's expansion policy does (without it, the run is held to the given scope), and `interface` names the network interface on the engine's host for the run's traffic, as `amass enum -iface` does; the `plan_id` covers all three. `brute_force` and `alterations` turn on name guessing in active mode. Starts nothing. |
| `start_enumeration` | Starts the planned enumeration, with the same `target`, `mode`, `also`, `expand`, `brute_force`, `alterations` and `interface`, after the user approves it. When another engine on the database is enumerating the same scope, the engine's session joins that job (the run records `job` and `joined`, and the result tells the assistant to say so). |
| `enumeration_status` | Lists the runs recorded in the database, or shows one with its progress (the whole job's, for a run that joined one), the job's workers while it runs (`GET /sessions/{token}/workers`: live, background work, items leased and done), and, once finished, what the changes lens finds since it started. A run that ended before its work was done (lost, failed or timed out) carries `ended_early`, saying why and how many work items were left; the list carries one per such run. `elsewhere` marks a run this server did not start, such as one of `amass enum`, read from the job records (`sessions.JobRuns`): it can be read, not stopped. `wait_for_proposals` returns at once when a run ends, with `runs_ended`. |
| `stop_enumeration` | Ends a run and its engine session; other engines' workers on the same job carry on. |
| `enumeration_scope` | Shows a running run's scope (`GET /sessions/{token}/scope/{type}`): its organizations and how many domains, addresses, netblocks, ASes and street addresses it holds. With `asset_id`, explains where a stored asset stands (`GET /sessions/{token}/standing/{id}`, `scope.Explain`): the gate's standing (`StandingOf`), its own (`Standing`), the scope entry it matches exactly or only nearly (accuracy below 100, which the gate does not count), its admission decision, and whether the gate holds it. Read-only. |
| `watch_target` | Re-runs a planned enumeration every N hours (at least 6) after one approval, until stopped; a due run joins the scope's job when another engine is running it. |
| `list_watches` | Lists watches with their schedule, next run and what the last finished run found (the changes lens since it started). |
| `stop_watch` | Removes a watch. |
| `read_documents` | With the user's approval, has the document model named in `options.ai.documents` read a domain's or organization's documents in full (fetched again; the database keeps no copy) and stores the validated findings: assets, relations and field values in OAM terms (at most 10 documents per call, default 2; each version is read once). Returns counts unless `options.ai.documents.share_with_assistants` is set. |
| `contribute` | With the user's approval, writes up to 50 items an assistant found by other means into the Asset Database: assets, relations and properties, each checked against the OAM schema and carrying its evidence. A relation or property names an asset by an earlier item's index or by an exact type, field and value that matches one stored asset. Items are tagged with the source `amass-ai:<client>` and count like other stored data; new assets are also given to the running enumerations. |
| `list_proposals` | Lists ownership, merge, identity, person-named and name (person or organization) proposals, and assistants' contributions (`ctb-`); with `links`, what became of the approval links given in the last week; with `id`, one proposal in full, as the user is shown it when asked to decide it. |
| `review_proposal` | Approves, rejects or retracts a proposal; approving and retracting write to the Asset Database after the user approves. The approval shows what approving and declining do, the proposal's evidence and advice, and what the database holds about each asset it is about: what it is, its relationships and the sources that recorded it. Approving a name proposal (`nk-`) takes `as`: `person` or `organization`. A contribution can only be retracted. |
| `list_data_sources` | Lists which data sources have credentials and where they come from (the datasources file, the environment or the database's encrypted store), never the credentials. |
| `add_data_source_key` | Gives the user a one-time local link (15 minutes, single use) to a form that writes a data source's credentials to the database's encrypted store when the server has the secrets key (see [SECRETS.md](SECRETS.md)), otherwise to the datasources file; the key never passes through the assistant. |
| `export_check` | Says which systems the exports send to or read from are set up and usable, as `amass export check` does (`lenscli.CheckExports`): each is made from the configuration and the stored credentials and, when it can be, asked once with a request that only reads. Operator only, since it contacts those systems; never returns a credential. |
| `query_stats` | Says how the Asset Database has been read, as `amass db query-stats` does: each table's whole-table and index scans, the least used indexes, and, when Postgres records them (`pg_stat_statements`), the queries that took the most time, their values made parameters. Read-only; operator only, since query shapes describe the database's use. |
| `apply_config` | Writes a complete configuration draft (see `describe_config` and `validate_config`) to the configuration file after the user approves it and sees the exact masked diff. Refuses a draft that sets data source credentials. |

Over HTTP the operator tools are offered only to clients that present
`AMASS_MCP_OPERATOR_TOKEN`, which must differ from the read-only token;
a session belongs to the token that opened it. Over stdio,
`amass ai -operator mcp` (or `amass-mcp -operator`) enables them for
whoever can start the process. Operator sessions use event streams so the
server can ask for approval in the middle of a tool call.

Approval: `start_enumeration`, `apply_config`, `contribute` and the
writing `review_proposal` decisions ask the user first, in order of
preference:

1. the client's own dialog (MCP elicitation: an input-required result on
   protocol 2026-07-28, an `elicitation/create` request on earlier
   versions);
2. from the HTTP server with `AMASS_MCP_PUBLIC_URL` set, a one-time local
   approval link (15 minutes) the assistant gives the user: the page shows
   the action and carries it out only when the user presses Approve, a form
   POST a model fetching the page cannot make (a client on the stdio relay
   gets these too). A link survives a restart of the server: each one's
   tool call is kept in `AMASS_MCP_APPROVALS` (by default `approvals.json`
   beside `AMASS_MCP_RUN_JOURNAL`, readable by the server's user only)
   under a hash of the link's ID, never the ID itself. Approving a link
   after a restart makes the same call again and carries it out only if it
   asks for exactly what the page showed; if the data changed since, the
   page says so and nothing is done. Declining to approve a proposal
   (review_proposal approve), on the page or in the dialog, rejects it, as
   reject would; declining any other action only discards it. What became
   of each link given in the last week (approved and whether it worked,
   declined, still awaiting, expired unused) is kept beside that file
   (`approvals-history.json`, again without the IDs) and listed by
   `list_proposals` with `links`;
3. otherwise (stdio) the client's own tool-call approval, helped by the
   tool annotations, unless `AMASS_MCP_REQUIRE_CONFIRMATION=true`, which
   refuses instead.

These are safeguards against a model acting on its own; the operator token
is what authorizes a client. Each run and decision records who approved it
and how.

Enumerations (`internal/collect`) are confined to the approved scope, and
expand only when the plan allows it. Active mode adds zone transfer
attempts and certificate and service probes on the configured ports, and
covers at most a /16 IPv4 or /48 IPv6 range; brute forcing and name
alterations run only when the plan asks for them. A plan's interface
replaces `options.interface` for that run, and the engine refuses to start
a run whose interface its host does not have. An active plan's
`active_route` (an interface or a proxy URL such as `socks5h://tor:9050`)
and `active_udp_route` replace `options.active_route` and
`options.active_udp_route`; a plan never carries a proxy password, and the
engine refuses to start a run whose proxy it cannot reach. Any number of
runs may run at once, each scope once; a run ends when its work settles,
after 30 minutes without progress, or after 24 hours. Runs are recorded in
`AMASS_MCP_RUN_JOURNAL` and resumed after a restart while the engine
still has them. Watches are kept in `AMASS_MCP_WATCHES` (at most 32); a
due run that cannot start because its scope is already being collected is
retried an hour later. When the Asset Database keeps a journal (PostgreSQL or SQLite),
runs and watches are kept in its `runs` and `watches` topics instead
(`internal/coord`), so MCP servers on one database list each other's runs
and share the watches; the files' records are moved into an empty topic
once. Leases in the database keep two servers from supervising one run or
starting one watch's due run twice.

Contributions (`internal/review/contributions.go`,
`internal/graph/oamrepo/contribute.go`) are journaled as kind
`contribution` with what was written: the entities, edges and properties,
and whether each property was there already. A write that fails part way,
or that cannot be journaled, is undone at once. Retracting one
(`review_proposal` or `amass review retract`) removes the properties it
added, then each edge with no source left and each entity with no source
and no edges left, so what a collector also observed stays.

Unless `options.ai.contributions.strong_evidence` is set, a strong signal
that rests on contributions counts as supporting
(`internal/lens/contributions.go`): it keeps its weight and corroborates,
but cannot be the strong signal. Each occurrence of a signal is one way its
evidence holds, and needs each of its links: every edge of a witness chain,
or, for a duplicate pair, the records of the shared value on both
organizations. A link whose records only `amass-ai:<client>` sources
recorded makes its way rest on contributions, and the signal rests on them
when every way does. So an assistant's website edge to a collected domain
cannot widen scope, while a value a collector also recorded keeps its
strength. The lens reads sources only for strong signals' evidence, once
per search. This applies to ownership gaps (`GapSignal.Contributed`),
related-domain and infrastructure scoring (`ContributedSignals`, which
scope admission follows) and duplicate merges (`AutoMergeable`);
`oamrepo.New` carries the setting on every configured adapter.

Connecting an assistant to the Compose environment is covered by
`scripts/ai-connect.sh` in amass-docker-compose (see its `AI.md`).

## Transport

Both servers use the official MCP Go SDK
(`github.com/modelcontextprotocol/go-sdk`). The HTTP server keeps Amass's
own checks in front of the SDK's Streamable HTTP handler: a bearer token,
local browser origins only, a 1 MiB request limit, JSON responses (no
server-sent event stream), and idle-session expiry with a session cap.
Only sessions Amass admitted reach the SDK, and expired or evicted
sessions are closed in the SDK too. Session IDs are 192 random bits.

## Stdio relay

`amass-mcp -relay <url>` serves no tools itself. It relays a stdio client
to the HTTP server at `url` (`internal/ai/mcprelay`): each JSON-RPC message
the client writes goes out as a Streamable HTTP request with the bearer
token from `AMASS_MCP_TOKEN` (`AMASS_MCP_OPERATOR_TOKEN` with `-operator`),
the session and protocol version headers the server set at initialize; JSON
and event-stream replies come back one message per line, and the session is
ended when the client leaves. A request the server cannot answer gets a
JSON-RPC error, so the client does not wait. The client then has the HTTP
server itself: the drawing and approval links, the one run journal, and
the same tools as the HTTP clients. The relay opens no standalone event
stream, so the server's unsolicited notifications reach it only on the
stream of a request in progress.

Run it where the server's token is set, such as inside the server's
container: `docker exec -i <mcp container> /bin/amass-mcp -relay
http://127.0.0.1:8090/mcp`. The token never appears in the client's
configuration.
