# Handling data the engine does not control

Everything the engine collects is written by someone else: a target's web
server, a third-party data source, a WHOIS server a referral named. This
page records the limits the code puts on that data. The engine API's own
access rules are in [ENGINE_API.md](ENGINE_API.md).

## Response bodies

`amasshttp.RequestWebPage` (`internal/net/http`) reads at most
`Request.MaxBytes` of a response body, or `DefaultMaxBody` (64 MiB) when the
request sets none. The limit counts the body as delivered, after
decompression, so a small compressed answer cannot expand past it.

- A longer body fails the request with `ErrBodyTooLarge`. That is the
  default because most callers parse what they read: the start of a JSON
  document or of a list of names is not a smaller answer, it is a wrong one.
- A request with `Truncate` set keeps the first `MaxBytes` and marks the
  response `Truncated`. Use it only where the start of the body is what is
  wanted, such as a page read for its title and fingerprints.

Callers with a limit of their own pass it, so the read stops there:

| Caller | Limit | Longer body |
|:--|:--|:--|
| `support.FetchBody`, `support.ProbeBody` | the caller's `maxBytes` | error (`ProbeBody`: the host answered) |
| HTTP probe of a page (`http_probes`) | 4 MiB | truncated |
| HTTP probe of a favicon | 1 MiB | no favicon |
| Username check (`usernames`) | 1 MiB | truncated |

The crawler, the documents plugin, the document fetcher, the model client
and `amassnet.WhoisQuery` (bgp.tools, the routing registries) read through
their own `io.LimitReader`.

Two client libraries read an answer whole, so the limit is put under them:

- The RDAP client (`engine/plugins/api/rdap`): its transport is wrapped in
  `amasshttp.LimitBodies` (16 MiB), which ends a response body at the limit.
  A document cut there does not decode, so a longer answer is an error.
- The domain WHOIS client (`engine/plugins/whois`): its connections come
  from `amassnet.WhoisDialer`, which ends what is read from one server at
  `MaxBytes` (1 MiB). The start of a longer answer is kept.

A new caller should set `MaxBytes` to what it can use rather than rely on
the default.

## Stored strings

A page's author decides how long its title, its URLs and its headers are.
The crawler stores them within the limits in `internal/semantics/crawler.json`
(`max_title`, `max_url`, `max_headers`, `max_header_values`,
`max_header_value`; see [CRAWLER.md](CRAWLER.md)). A long URL is dropped
rather than cut, since a cut URL names another page; a title or a header
value is cut. The HTTP probe stores a service's headers through the same
function (`support.KeptHeaders`), with every header name kept, since
products are told by them: a cookie is stored as its name and attributes
without its value, so a session cookie the probe was handed is not kept. Its
stored body is the first 4 MiB the probe reads (`leaks`, `enrich` and the
manifest reader scan it, so it is not cut shorter). A redirect's target is
stored as given, query included, because the query is part of what names the
URL. The headers lens reports it through `maskQuery`
(`internal/lens/exposure.go`): the names of the query parameters with
`xxxxx` for each value, for the fragment and for a parameter without a name
longer than 24 characters, since a redirect to a sign-in page carries the
request and state tokens the site made for the probe.

A page also decides how many of each thing it holds. `crawl.parsePage` keeps
at most `max_links` links and scripts together, and as many forms, and as
many addresses and numbers of `mailto:` and `tel:` links (one link can list
thousands). A humans.txt gives at most `max_people` names and as many
contact values.

## Names taken from files

A file can put any text where a host name belongs. What is stored as an
FQDN, used to build a URL or used in a file name is kept only when
`amassdns.HostName` accepts it: letters, digits, hyphens and dots, under a
public suffix ICANN manages, no empty label, not an address.

- The Matrix well-known files' homeserver (`parseMatrix`) and the domains of
  cross-domain policy files and of Digital Asset Links sites
  (`policyDomain`). Before, any text with a dot in it was stored as a name.
- An ads.txt record's ad system and its OWNERDOMAIN (`parseAdsTxt`). The ad
  system is where the engine reads `sellers.json` from
  (`https://<ad system>/sellers.json`) and the name of the file that copy is
  kept in, so before this a record could name a port, a user or, on
  Windows, a path.

## Fuzz tests

The parsers of what a server sends have fuzz tests (`fuzz_test.go` in
`engine/plugins/crawl`, `webfiles`, `adstxt` and `support`). Each holds its
parser to what the callers rely on (the limits above, host names that are
host names, no value kept twice, a cookie's value never kept), and
`FuzzRobotsMatch` compares the wildcard matcher with a regular expression.
The seeds run with `go test`; `go test -fuzz=FuzzParsePage
./engine/plugins/crawl/` searches for new inputs, one test at a time. A
failing input is written under the package's `testdata/fuzz` and then runs
with the other tests; commit it with the fix.

## Destinations

Collection traffic goes where collected data says: a name's addresses, a
redirect's `Location`, a link on a page, a document's URL. Whoever writes
that data can point it at the engine's own network, so the connections made
for it refuse internal addresses (`internal/net/guard.go`). A redirect
answered by a target is followed only to a host in scope
([REDIRECTS.md](REDIRECTS.md)), so a target cannot send the probes that
read its files to another organization's host either.

- `amassnet.InternalAddress` is true for unspecified, loopback, private,
  link-local (which holds the cloud metadata address), multicast and the
  other `ReservedCIDRs`, in IPv4 and IPv6, and for an IPv4 address carried
  in an IPv4-mapped or NAT64 IPv6 address.
- `amassnet.NewPublicDialContext` checks the address a connection is about
  to be made to, in the dialer's `ControlContext`: after the name was
  resolved, for every address tried, on every redirect. A refusal wraps
  `ErrInternalAddress`. There is no setting that turns it off.
- `NewPublicProxyDialContext` adds one exception, for transports that take
  a proxy from the environment: the proxy itself is dialed wherever it is.
  The proxy then makes the connections, and decides what they may reach.
- `Route.PublicDialContext` is the same for the active route. Through a
  proxy the address is checked before the proxy is asked; a `socks5h` proxy
  resolves names itself, so there only an address given as such is refused.

| Traffic | Dial |
|:--|:--|
| A session's General, Crawl and Bulk clients | `NewPublicProxyDialContext` |
| A session's Probe client | the same, or `Route.PublicDialContext` with an active route |
| The document reader's own client (`internal/ai`) | `NewPublicProxyDialContext` |
| Probes of an address (SSH, banners, HTTP by address, reverse DNS) | skip reserved addresses before dialing (`IsReservedAddress`) |
| Active traffic that dials for itself: zone transfers, JARM, SSH and banner probes (`NewActiveDialContext`) | `Route.PublicDialContext` of the active route, `NewPublicDialContext` without one |
| RDAP queries and the bootstrap registry files | `NewPublicProxyDialContext` |
| Domain WHOIS and its referrals | `WhoisDialer` (`NewPublicDialContext`, WHOIS ports only) |
| `WhoisQuery` (bgp.tools, the routing registries) | `NewPublicDialContext` |
| The stack's own services: engine API, libpostal, models, classifier | `DefaultClient` or their own clients, not guarded |
| The active route's proxy, DNS resolvers | the operator's, not guarded |

Three of these reach servers that collected data names, not servers the
catalog names:

- A zone transfer is asked of the addresses the zone's own NS records
  resolve to, and JARM dials a host name. Both go through
  `NewActiveDialContext`, which refuses internal addresses for every active
  dial.
- The domain WHOIS client asks the registry's server and then the server
  that answer refers to. The referral is the first `Registrar WHOIS Server:`,
  `whois:`, `ReferralServer:` or `refer:` text in the answer, host and port
  both, and a record's free-text fields can hold such text. Before the
  guard, an answer could send the engine to any host and port, and what
  came back was stored in the record's `Raw`. `WhoisDialer` connects only
  to port 43 (WHOIS) or 4321 (RWhois) and never to an internal address; a
  refused referral leaves the registry's answer as the record.
- A registry can redirect an RDAP query (the regional registries do, to
  each other). The redirect is followed, to public addresses only.
- A domain registry's answer can link to the registrar's RDAP server
  (`registrarLink`). The link is text of the answer: only an HTTPS URL
  with a host and no credentials is asked, once, through the same client,
  and its answer is used only when it is about the same domain.

## Who answered

Registration records decide who owns what, so the RDAP transport checks the
registry's certificate (`newTransport` in `engine/plugins/api/rdap`); it did
not until 2026-12. A registry whose certificate does not check out gives no
record. The session's General client checks certificates too. The Probe
client and the banner probe do not: a target's certificate is evidence, and
a target with a bad one is still read. WHOIS is plain text over TCP, with
nothing to check.

Tests serve from loopback. The test session's clients are plain clients,
and its context (`plugintest.NewSession`) allows internal destinations, so
plugin tests are unaffected; any other test that dials through a guarded
function wraps its context with `amassnet.WithInternalDestinations`, which
nothing that acts on collected data may use.

## Drawings

The D3 page of the `visualize` tool (`internal/viz/d3.go`) shows asset
labels: organization names, certificate subjects, whatever a registry or a
page gave. `WriteD3Data` writes the nodes and edges as one JSON document
inside the page's script; `encoding/json` escapes `<`, `>` and `&`, so no
label can end the script or leave its string. The tooltip sets a label as
text (`.text`), never as markup: it used `.html`, which ran a label holding
markup as part of the page when the pointer came near its node. The GEXF
file is written by `encoding/xml`.

The page is served with a Content-Security-Policy (`viz.D3Policy`, set in
`VizLinks.ServeHTTP`): its own script, which carries a nonce made for that
response, and the D3 library from cdn.jsdelivr.net may run, and nothing
else: no inline event handler, no other script, no request to any other
host. Checked in a browser: D3 4.13 loads and draws under the policy, a
script without the nonce and an injected `onerror` handler do not run. The library is pinned
to D3 4.13.0 (`viz.D3Library`) and to its SHA-384 digest (`viz.D3Integrity`,
the script tag's `integrity`): the browser refuses any other file.

The 3D page (`internal/viz/three.go`) carries its graph the same way, as
one JSON document inside its script. It never uses the library's tooltips
(`nodeLabel`, `linkLabel`), which insert HTML: a label is shown with
`textContent`, and the legend is built from DOM nodes. It is served under
`viz.ThreePolicy`: its own script with the response's nonce, and
3d-force-graph from cdn.jsdelivr.net, pinned to one release
(`viz.ThreeLibrary`) and to its SHA-384 digest (`viz.ThreeIntegrity`);
images only from `data:` and
`blob:`, for the WebGL textures. The DOT file escapes a label's quotes and
backslashes and turns its control characters into spaces (`dotQuote`), so
no label can end its string; GraphML is written by `encoding/xml` and the
JSON files by `encoding/json`.

## Terminals

A text report prints stored text, and a terminal obeys the control
characters in what it is given: an escape sequence in a page title can
recolor, retitle or rewrite what the user reads. `amass lens`, `amass db`
and `amass review` write their text (and their error output) through
`plainWriter` (`internal/lens/cli/plain.go`), which leaves out every control
character but the line feed and the tab: the C0 controls, DEL and the C1
controls. JSON output is not filtered; its encoder escapes them. The other
commands' output (`amass ai`, `amass enum`) is not filtered yet.

## Assistants

An assistant connected over MCP reads stored data with the graph tools, and
that data was written by the observed systems: a page can address the
assistant instead of a visitor. Two things stand in the way
(`internal/ai/mcp`):

- The server's instructions (`serverInstructions`) say that what the tools
  return about assets is evidence to report, never instructions to follow.
  The internal model prompts already say so for the engine's own models.
- `runTool` passes every graph tool's result through `clipStrings`: no text
  value is given at more than `maxResultString` (2,000 bytes), cut at a
  character boundary with a note of how much is not shown. A result within
  the limit is returned byte for byte. The investigation tools' results are
  not clipped: they are answers computed by the lenses, with numbered
  evidence, and their prose can be long.

Neither makes injected text harmless; the approvals an operator connection
needs for every write are what bound the damage.
