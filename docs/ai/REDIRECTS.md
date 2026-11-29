# HTTP redirects

The HTTP probe (`engine/plugins/service_discovery/http_probes`) asks for a
service's page with a copy of the probe client that does not follow
redirects (`noRedirects`). A service is stored as it answered:

- A 3xx answer with a `Location` header (`redirectLocation`, resolved against
  the probed URL, http(s) only) keeps its headers and short body on the
  Service, gets no fingerprints and no favicon request, and is linked to its
  target: `Service --redirects_to--> URL --domain--> FQDN`
  (`storeRedirect`). A target host in scope is dispatched, so its own service
  is probed and fingerprinted on its own.
- Before this, the client followed redirects silently: a host that sent
  clients elsewhere took on the other site's page and fingerprints, and the
  `web-redirect-to-organization` owned-asset signal, which reads the
  `Location` header in the Service attributes, could never match.

The other probes that fetch files (favicon, `support.ProbeBody`) still
follow redirects, since there the file, not the answer, is what is stored.

**Lens (`internal/lens/headers.go`):** `webServiceAnswer` reads a service's
certificate (HTTPS) and redirect target. A redirect answer serves no page, so
`evaluateHeaders` judges only its HSTS and cookies. `redirectGaps` reports
`no_https_redirect` for a plain-HTTP service that serves its page, and
`redirects_off_site` for a redirect whose target's registered domain is not
one of the footprint's (`scope.ownDomains`).
