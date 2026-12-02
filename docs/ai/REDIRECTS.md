# HTTP redirects

The HTTP probe (`engine/plugins/service_discovery/http_probes`) asks for a
service's page with a copy of the probe client (`sameOriginClient`) that
follows a redirect only while it stays on the probed origin (scheme, host and
port; `originOf`), at most `support.MaxRedirects` (5) times:

- A page reached on the same origin (a root that sends clients to /login or
  /console) is the service's own, and is stored and fingerprinted as usual.
- A redirect to another host or scheme is not followed. The 3xx answer
  (`support.RedirectLocation`, resolved against the last URL asked for,
  http(s) only)
  keeps its headers and short body on the Service, gets no fingerprints and
  no favicon request, and is linked to its target: `Service --redirects_to-->
  URL --domain--> FQDN` (`storeRedirect`). A target host in scope is
  dispatched, so its own service is probed and fingerprinted on its own.
- Before this, the client followed every redirect silently: a host that sent
  clients elsewhere took on the other site's page and fingerprints, and the
  `web-redirect-to-organization` owned-asset signal, which reads the
  `Location` header in the Service attributes, could never match.

## Redirects on the other requests to a target

A fetch that stores a file, not the answer, follows a redirect only where
`support.RedirectAllowed` (`engine/plugins/support/redirect.go`) lets a probe
go: to an http(s) URL on the host first asked or a host the caller's scope check
accepts, on the
scheme's own port or on the host and port first asked. A request to a target
then never leaves the scope, a file is never read from another organization's
host and stored under the target's, and a target cannot send the probe to a
port of one of its hosts that nothing in the session named. Any other redirect
is the answer: the file is not there.

| Request | Redirects followed |
|:--|:--|
| The HTTP probe's page | Same origin, `support.MaxRedirects` (above) |
| Web files and exposure checks (`support.ProbeBody`) | To a host in scope or admitted (`support.HostInScope`), `support.MaxRedirects` |
| A document's own URL, in active mode (`documents.fetchDirect`) | To a host or address in scope (the plugin's `inScope`), `support.MaxRedirects` (`support.ScopedRedirects`) |
| The crawler's robots.txt | To a host in scope or admitted, `robots_redirects` in `crawler.json` |
| The crawler's pages | None (`support.NoRedirects`); a redirect is followed as a link |
| An MTA-STS policy | None: a mail server never follows one (RFC 8461, section 3.3) |
| The HTTP probe's favicon | To a host in scope or admitted, or on the service itself, `support.MaxRedirects` (`support.ScopedRedirects`) |
| ads.txt, app-ads.txt and security.txt (`support.FetchDomainFile`) | To a host in scope or admitted, and once to another site (`support.DelegatedRedirects`) |
| A BIMI evidence document, a sellers.json | Any (the record or the ads.txt names the host; they are not requests to the target) |
| A document's archive copy, and the requests to data sources | Any (they are not requests to the target) |

- `support.ProbeBody` follows redirects itself, one request at a time with
  `support.NoRedirects`, so each request is paced for the host it goes to
  (`support.PaceProbe`), has its own timeout and is counted on its own
  (`support.RecordProbe`); `support.ScopedRedirects` paces from the client's
  `CheckRedirect` instead, for a caller that streams the body.
- The file stays stored under the URL that was asked for: an apex that serves
  its robots.txt from www keeps a robots.txt of its own, and an exposure
  check that an in-scope redirect answers is reported on the host that was
  asked, where a client finds it.
- A redirect to a host that then does not answer is still an answer from the
  host first asked (`ErrProbeAnswered`), so that host is marked checked; the
  other host's own Service event reads its files.
- The host first asked may always redirect on itself (same host and port),
  whether or not the scope check knows it: a service probed by its address
  keeps its own redirects.
- `support.DelegatedRedirects` is for a file a domain publishes about itself
  and may have another site serve. The ads.txt specification allows a single
  redirect out of the domain, which is how hosted ads.txt files work, so one
  https redirect to another site (on port 443) is followed; that site may
  not redirect again, not even back. A favicon served by another site is not
  read: the service then has no favicon hash.
- The dial guard in [UNTRUSTED_DATA.md](UNTRUSTED_DATA.md) applies to every
  redirect that is followed.

**Lens (`internal/lens/headers.go`):** `webServiceAnswer` reads a service's
certificate (HTTPS) and redirect target. A redirect answer serves no page, so
`evaluateHeaders` judges only its HSTS and cookies. `redirectGaps` reports
`no_https_redirect` for a plain-HTTP service that serves its page, and
`redirects_off_site` for a redirect whose target's registered domain is not one
of the footprint's (`scope.ownDomains`). A host that is an alias of a name in
another registered domain (`aliasTarget`, a SaaS platform's) is reported under
that platform: its services and findings carry `platform`, and the text shows
the platform's names and gaps once.
