# Web files read from live web hosts

Package `engine/plugins/webfiles` reads the files a live web host in scope
publishes for crawlers, apps, browser plugins and people. Each kind is its own
plugin (`Robots-Sitemaps`, `App-Association`, `Cross-Domain-Policy`,
`Web-App-Manifest`, `Matrix-Delegation`, `NodeInfo`, `Humans-Txt`,
`Statuspage`), all on
Service events at position 41 (the Probe phase); the catalog is
`internal/semantics/web_files.json` (`semantics.WebFilesCatalog`).

- **Trigger (`support.WebHostToCheck`):** active mode only; a Service whose ID
  (`support.ServiceAddress`, `<address>:tcp:443-<hash>`) names a host name,
  not an address, on port 443, whose standing is in scope or admitted
  (`support.HostInScope`). Each plugin marks the Service checked under its
  own source (TTL Service → URL, Identifier or FQDN) when it returns, and only
  once one of its requests got an answer, a 200 or not (`support.WebCheck`,
  `support.Answered`); a host that could not be reached is read again by the
  next event or run. Robots-Sitemaps' mark therefore means its sitemaps are
  stored.
- **Requests (`support.ProbeBody`):** the probe client, paced per host with
  `support.PaceProbe`, under the session's network semaphore, counted by
  `support.RecordProbe`; only 200 answers within the section's `max_bytes`.
  A redirect is followed to a host in scope or admitted, at most
  `support.MaxRedirects` times, each request paced for its own host; any
  other redirect means the file is not there ([REDIRECTS.md](REDIRECTS.md)).
  The file is stored under the URL that was asked for.
- **Files (`support.StoreHostFile`):** each file read is a URL joined to its
  host (`URL --domain--> FQDN`); the ads.txt and security.txt plugins use the
  same helper.

## Robots-Sitemaps

- `parseRobots`: Sitemap lines (absolute http(s) URLs, at most
  `max_sitemaps`) and Disallow paths cut at the first `*` or `$`, skipping an
  empty path or a bare `/` (at most `max_disallowed`).
- Disallowed paths: `robots.txt URL --disallowed--> URL` on the same origin,
  never fetched.
- Sitemaps: those robots.txt names, else `default_path`, each stored and
  linked `--sitemap-->` from the robots.txt URL (or from the index listing
  it). Only sitemaps on in-scope hosts are read. `parseSitemap` takes an XML
  sitemap index or URL set, or a text list, gzip-compressed or not. An index
  is followed one level, to at most `max_children` sitemaps.
- Pages: `sitemap URL --page--> URL`, at most `max_pages` per host. An entry
  whose path ends in one of `skip_extensions` (images, scripts, fonts,
  archives, media, Thumbs.db; `SitemapFiles.SkipsPage`) is skipped. A page on
  another in-scope host is also joined to that host (`--domain--> FQDN`) and
  the host is dispatched (`support.ProcessFQDNsWithSource`).

## App-Association

- Android (`android_paths`, `parseAssetLinks`): each `android_app` target's
  package name (`fingerprint.AndroidApp`, `android_app`) and signing
  certificate SHA-256 fingerprints (`fingerprint.AndroidCert`,
  `android_cert`, uppercase colon hex). A `web` target granted
  `delegate_permission/common.get_login_creds` names a site that may use the
  host's saved sign-ins: its host (`policyDomain`) is joined to the file's
  URL (`URL --shares_credentials--> FQDN`, `linkHosts`) and dispatched when
  in scope, at most `max_apps` sites, the host itself excepted. Other `web`
  targets are not read.
- Apple (`apple_paths`, the well-known location first, then the root copy;
  `parseAppleAssociation`): the app IDs in `applinks.details` (`appID`,
  `appIDs`), `webcredentials`, `appclips` and `activitycontinuation`
  (`fingerprint.AppleApp`, `apple_app`, `<team ID>.<bundle ID>`) and each
  team ID (`fingerprint.AppleTeam`, `apple_team`). A signed (CMS) file is not
  read.
- Each value is a fingerprint Identifier on the file's URL
  (`support.StoreFingerprint`), at most `max_apps` apps per file; a
  certificate or team is kept only with an app under the cap.

## Web-App-Manifest, Matrix-Delegation, NodeInfo, Humans-Txt

- **Web-App-Manifest** (`manifest.go`): the manifest the service's stored
  home page links (`manifestLink`, same origin only), else the first of
  `manifest.paths` that answers (`parseManifest`: a JSON object naming the
  app or how it starts). The name is kept on the file's URL
  (`manifest_name`); each `related_applications` entry on `play` is an
  `android_app` fingerprint, so `webFilePivot` reads it with the
  app-association files. A manifest at a path not in `manifest.paths` is
  stored but not read by that pivot.
- **Matrix-Delegation** (`matrix.go`): `/.well-known/matrix/server`
  (`m.server`) and `/client` (`m.homeserver.base_url`), the homeserver host
  stored as `URL --delegate--> FQDN` and dispatched when in scope.
- **NodeInfo** (`nodeinfo.go`): the discovery document's last schema link on
  the same origin, whose `software` is a `nodeinfo_software` fingerprint
  (`name/version`) on the Service; the services lens lists it as
  `nodeinfo: name/version` among the service's software.
- **Humans-Txt** (`humans.go`): `parseHumans` keeps email addresses anywhere
  and, in the TEAM and THANKS sections, links and the values of role fields
  that read as two to four capitalized words. Each name goes through
  `support.NameKind`: a person is linked from the file's ContactRecord
  (`LinkContactPerson`), an uncertain name is kept for review
  (`KeepUncertainName`), an organization's is dropped.

## Statuspage

- **Statuspage** (`statuspage.go`): only a host whose stored CNAME
  (`dns_record`, RRType 5) names a Statuspage page code, read with
  `semantics.DNSAccountOf("statuspage", ...)` from the `dns_accounts.json`
  entry that also links the registered domain to the
  `service_account:statuspage:<code>` account. It GETs `statuspage.path`
  (`/api/v2/components.json`) and keeps the list only when its `page.id` is
  that code (`statusComponents`), so a host that moved off the page stores
  nothing.
- Each component name (groups too; whitespace collapsed; at most
  `max_name_length` characters and `max_components` names) is a
  `status_component` property on the URL of the host's home page
  (`https://<host>/`, `URL --domain--> FQDN`).
- The list does not mark third-party components: a component another
  page's status feeds looks the same as the page's own ones and its
  integrations. So no Organization or `subprocessor` relation is drawn from
  it.

## Cross-Domain-Policy

- `parseCrossDomain`: the `domain` attribute of Flash
  `allow-access-from` and `allow-http-request-headers-from` elements and the
  host of Silverlight `domain uri` attributes (`policyDomain`): scheme, path
  and port dropped, a leading `*.` dropped, a bare `*`, other wildcards and
  addresses skipped, at most `max_domains`.
- Each domain is `policy URL --allowed_origin--> FQDN`; in-scope names are
  dispatched.

## Evidence (`lens.webFilePivot`, from `FindRelatedDomains`)

For each own apex and the hosts beneath it (`apexHosts`, shared with
`allowedOriginPivot`), the stored files are resolved by URL (`hostFiles`).
A host that is an alias into another registered domain (`aliasTarget`, a
CNAME to a SaaS platform's vanity name) serves the platform's files, shared
by every customer, and is skipped:

- `shared-app-association` (strong 0.7, hub 25): another domain whose
  app-association file carries the same `android_app` or `apple_app`
  Identifier, through `fingerprintSiblings`, when the app ID is in one of the
  organization's namespaces (`appNamespace`: the reverse-DNS prefix names one
  of its registered domains);
- `shared-vendor-app` (supporting 0.3, hub 25): the same for an app in
  another namespace, such as a SaaS vendor's that every customer declares;
- `shared-app-publisher` (supporting 0.5, hub 25): the same for
  `android_cert` and `apple_team`;
- `shared-sign-in` (strong 0.7): each site an asset links file shares the
  host's saved sign-ins with (`namedHosts` over `shares_credentials`);
- `allowed-origin` (supporting 0.55): each domain a cross-domain policy file
  names (`namedHosts` over `allowed_origin`), the same signal the CORS and
  frame-ancestors headers give.

Sitemaps and disallowed paths give no related-domain evidence; their value is
host discovery and the record of what a site hides from crawlers.
