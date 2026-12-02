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
and the WHOIS client read through their own `io.LimitReader`.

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
stored body is the first 4 MiB the probe reads. A redirect's target is
stored as given, query included.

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
| The stack's own services: engine API, libpostal, models, classifier | `DefaultClient` or their own clients, not guarded |
| The active route's proxy, DNS resolvers | the operator's, not guarded |

Not yet guarded: the RDAP client (it follows registries' referrals), WHOIS
referrals and zone transfers (`NewActiveDialContext`), which reach servers
that registries and DNS name.

Tests serve from loopback. The test session's clients are plain clients, so
plugin tests are unaffected; a test that dials through a guarded function
wraps its context with `amassnet.WithInternalDestinations`, which nothing
that acts on collected data may use.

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
