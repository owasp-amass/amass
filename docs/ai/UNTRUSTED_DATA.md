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
