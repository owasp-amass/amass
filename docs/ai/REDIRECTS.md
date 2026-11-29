# HTTP redirects

The HTTP probe (`engine/plugins/service_discovery/http_probes`) asks for a
service's page with a copy of the probe client (`sameOriginClient`) that
follows a redirect only while it stays on the probed origin (scheme, host and
port; `originOf`), at most `maxSameOriginHops` (5) times:

- A page reached on the same origin (a root that sends clients to /login or
  /console) is the service's own, and is stored and fingerprinted as usual.
- A redirect to another host or scheme is not followed. The 3xx answer
  (`redirectLocation`, resolved against the last URL asked for, http(s) only)
  keeps its headers and short body on the Service, gets no fingerprints and
  no favicon request, and is linked to its target: `Service --redirects_to-->
  URL --domain--> FQDN` (`storeRedirect`). A target host in scope is
  dispatched, so its own service is probed and fingerprinted on its own.
- Before this, the client followed every redirect silently: a host that sent
  clients elsewhere took on the other site's page and fingerprints, and the
  `web-redirect-to-organization` owned-asset signal, which reads the
  `Location` header in the Service attributes, could never match.

The other probes that fetch files (favicon, `support.ProbeBody`) still
follow redirects, since there the file, not the answer, is what is stored.

**Lens (`internal/lens/headers.go`):** `webServiceAnswer` reads a service's
certificate (HTTPS) and redirect target. A redirect answer serves no page, so
`evaluateHeaders` judges only its HSTS and cookies. `redirectGaps` reports
`no_https_redirect` for a plain-HTTP service that serves its page, and
`redirects_off_site` for a redirect whose target's registered domain is not one
of the footprint's (`scope.ownDomains`). A host that is an alias of a name in
another registered domain (`aliasTarget`, a SaaS platform's) is reported under
that platform: its services and findings carry `platform`, and the text shows
the platform's names and gaps once.
