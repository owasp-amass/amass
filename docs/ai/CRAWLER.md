# Web crawler

The `Crawler` plugin (`engine/plugins/crawl`) crawls each live web host in
scope in active mode, from its default HTTPS origin. Its limits are data in
`internal/semantics/crawler.json`. `Service->Crawler: active: false` in the
transformations turns it off (`config.Transformation.Active`, checked by the
pipeline's `pluginInactive`).

## Code layout

`plugin.go` holds the plugin and the crawl of one host (`check`, `crawl`);
`walk.go` the session's claim on a host and the hand-off of the hosts a
crawl found (`walk`, `begin`, `end`, `handOff`, `webService`); `fetch.go`
the fetcher and per-URL freshness (`fetcher`, `fresh`, `storedRedirect`,
`skips`);
`samesite.go` the same-site detection (`sameSite`, `knownSameSite`,
`siteKeys`); `robots.go` reading and applying robots.txt; `store.go` what a
crawl stores; `sitemap.go` the sitemap seeds; `parse.go` and `builtin.go` the
built-in crawler.

## Interface

`crawl.Crawler` is what every crawling backend implements:
`Crawl(ctx, Request, out func(Page) error)`. A `Request` carries the seeds, a
`Follow` test (the origin, and its robots.txt), and page, depth, byte and time
limits. A `Page` carries the URL, status, content type, size, depth, title,
links, scripts and forms. The built-in crawler (`builtin.go`) reads breadth
first with a `Fetcher` the plugin gives it; a CROWler backend will implement
the same interface.

## Rules

- Triggered by a Service on port 443 of an in-scope host name
  (`support.WebHost`, no Service TTL). A site is walked once per session (an
  in-memory claim, released when the host answered nothing, so a later event
  tries it again).
- Each URL keeps its own TTL, URL->File: every URL the crawler reads is marked
  (`MarkAssetMonitored`), and a URL marked within the TTL is not fetched but
  walked (`fresh`): its stored File's `contains` URLs, or its stored
  redirect's Location, are queued as if read. A later crawl fetches only what
  is new or stale (`walked` in the log counts the pages walked). robots.txt is
  read on every walk, but requested once a session: each robots.txt request's
  answer (status, headers, body) is kept for the session by
  `support.FetchRobots` (`support/robots_cache.go`), which Robots-Sitemaps
  reads through too (`support.ProbeRobots`), so a host's robots.txt is sent
  for once whichever plugin asks first. Each keeps its own byte limit and
  redirect rules; an answer cut at a smaller limit than the asker's is asked
  again, and a request that failed is not kept, so a retry asks the host.
- Seeds: the home page, then up to `max_sitemap_seeds` pages on the origin that
  its sitemaps list, as Robots-Sitemaps (Position 41, same Service event)
  stored them: `robots.txt --sitemap--> sitemap`, an index's `--sitemap-->`
  one level, the default sitemap path, and `sitemap --page--> URL`
  (`sitemap.go`). The robots rules still decide what is fetched.
- After its own crawl, up to `max_followed_hosts` of the in-scope hosts the
  crawl found linked are crawled too, one hop only, and only those whose web
  service (port 443) Robots-Sitemaps marked read within its TTL and before
  this session began (`webService`). Each is handed off as its own event of
  that stored Service (`handOff`), not crawled inside the handler, so one
  event no longer holds a crawler slot for six sites (up to 30 minutes); the
  host is remembered as one hop (`crawlMemory.oneHop`), so its own walk hands
  off nothing in turn. A canonical site a first page names is handed off the
  same way when its web service is stored, and otherwise walked by the same
  event. Robots-Sitemaps marks a service when it
  starts reading it, so a mark made during the session does not mean the
  sitemaps are stored; such a host has its own Service event in this session,
  which reaches the crawler after them. A host serving no web is not tried. This reads an origin whose
  Service was stored before the crawler ran and so sends no new event (a
  www page linking to the apex, say).
- robots.txt (`robots.go`): the `User-agent: *` groups, longest match wins,
  Allow wins a tie, `*` and `$` (RFC 9309). 4xx: no rules. 5xx or no answer:
  nothing is fetched. A redirect is followed up to `robots_redirects` times to
  an in-scope host (`support.RedirectAllowed`, the rule of the web files; see
  [REDIRECTS.md](REDIRECTS.md)); a redirect out of scope, or too many, means no
  rules (the file is unavailable, RFC 9309 2.3.1.2). Each robots.txt answer is
  stored as an `http_response` on its URL, and the outcome (`rules`, `none:
  404`, `unreadable: <error or status>`, `unavailable: ...`, with `; home page
  disallowed` when the rules keep the crawler off `/`) is the `robots`
  attribute of the "site crawled" log line, which also gives `pages`, `links`,
  `scripts`, `sitemap_seeds`, and `failed` with `last_error` when fetches got
  no answer. Not shared with the web files' parser, which keeps every group's
  Disallow paths as evidence and drops a bare `/`.
- A plain-HTTP link to the crawled host is followed as its HTTPS URL (sites
  often write absolute `http://` links that redirect); the link is stored as
  written.
- Fetches use the probe client without following redirects
  (`support.NoRedirects`; a redirect on the origin is followed as a link),
  `support.PaceProbe`, the session's NetSem and `support.RecordProbe`, and read
  at most `max_bytes` (a larger page is stored without its links).
- Static files (web_files.json sitemaps `skip_extensions`) and documents
  (documents.json types) are not fetched; documents are left to the Documents
  plugin.

- Catch-all virtual hosts, at the first page a crawl answers 200 (its home
  page, or where its home page redirects): a page whose canonical URL
  (`link rel=canonical`, or else `og:url`) is on another in-scope host stops
  the crawl and that host is walked instead; otherwise a page that is the
  same page as a host's already crawled in the session stops it
  (`sameSite`, `siteKeys` in `samesite.go`). Two pages are the same when
  they share a key: `body` (the path and the body with the host's own name
  left out) or `shape` (the path, the title and the set of link targets, a
  link to the host itself counted by its path and any other without its
  query, for a page with at least `same_site_min_links` targets). The shape
  key exists because the body key alone missed real catch-all hosts: a CMS
  gives each host's cached copy its own form tokens, a CDN in front of one
  host adds markup, and the canonical link names whichever host was asked.
  Either way the home page URL
  gets `same_site_as`, and while that is within the TTL the host is not
  walked (`knownSameSite`, "site skipped" in the log).

## What is stored

- A page answered 200: `URL --domain--> FQDN`, `URL --file--> File{url, name,
  type, size}` and a `title` property on the File.
- A catch-all host's home page URL: a `same_site_as` property naming the first
  host's home page URL.
- A page whose canonical URL is another URL: a `canonical_url` property on its
  URL.
- Each link and script: `File --contains--> URL`. A page's first
  `max_page_links` links and scripts are read and all followed on the origin;
  `max_links` of them are stored, the first link to each other host first,
  then the origin's own, then the rest (`pickLinks`), so navigation cannot
  crowd out the hosts a page names.
- Each script a page loads: `File --contains--> File{url, name, type:
  script_type}` (text/javascript, RFC 9239), not fetched, so a lens can tell a
  page's dependencies from its links. A script on a new in-scope host links
  that host as `File --contains--> FQDN` and dispatches it.
  `contains` is a mention, so no ownership passes.
- Each form: `form` on the page's URL, its method and action
  (`POST https://www.example.com/search`), at most `max_page_links` a page;
  a form with a password input also gives `login_form` (the form's action).
- A script from another registered domain loaded without an integrity hash
  (its tag has no `integrity` attribute, Subresource Integrity):
  `unpinned_script` on the page's URL, the script's URL. A pinned script, or
  one of the page's own registered domain, gives none.
- A redirect (a 3xx answer with a `Location`): `URL --redirects_to--> URL`,
  the target joined to its host (`URL --domain--> FQDN`), as the HTTP probe
  records a service's redirect; an in-scope host found this way is
  dispatched. The crawl's log line counts them (`redirects`). The
  related lens reads them both ways (`web-redirect-to-organization`,
  `organization-redirects-to`), and so do the ownership signal
  `web-redirect-to-organization` and the org-units domain link.
- Every answer (pages, redirects, errors): an OAM `HTTPResponseProperty`
  (status and headers) on its URL. `support.KeptHeaders` drops crawler.json's
  `volatile_headers`, keeps a `Set-Cookie` as its name and attributes without
  its value or `Expires` (`cookieShape`), and writes a CSP nonce as `'nonce'`.
  The property's value is the status and a digest of the headers, so the same
  answer is one tag and a changed one a new tag (no stale headers from the
  SQLite deep merge).
- A page read: `fingerprint.FromHTTP` on its URL (title, analytics IDs), not
  `body_sha256`, which dynamic pages change every crawl.
- A document link on an in-scope host is dispatched (the Documents plugin reads
  it); an in-scope host other than the crawled one is linked and dispatched.
- Lenses that list documents (`documents`, `document_sources`) skip Files whose
  type is not a document type (`DocumentRules.IsDocumentType`).
- What a page names as its generator (`meta name=generator`): a `generator`
  property on its URL, as written, cut like a title. The lenses read it
  with the page's answer (`crawledResponse.Generator`), and
  `generatorProduct` reads a product and version from it. Every lens that
  names a crawled page's software takes it from `crawledResponse.products`
  (the header fingerprints plus the generator): the crawled software of the
  services, vulnerable and exposure lenses, a crawled login page's
  products, and the headers lens's site products. Its source is
  the HTML standard's definition of the generator, and its evidence the
  text as written, since the page states it and no fingerprint infers it.
- The client-side libraries a page was found running, when a crawler that
  runs pages in a browser gives them (`Rendered.Libraries`; the CROWler
  plugin reads them from a web object's `details.detected_tech`, which its
  detection rules fill): a `library` property on the page's URL for each, a
  key and the version the library reported of itself in the page
  (`jquery 3.6.0`; `semantics.LibraryValue` writes it and `ParseLibrary`
  reads it, and neither takes anything but a key and a version). The lenses
  read them with the page's answer (`crawledResponse.Libraries`), and
  `libraryProducts` names the product by the `library` fingerprint of
  `product_fingerprints.json` whose pattern begins with the key, so
  `crawledResponse.products` carries them to the same lenses as the
  generator. A key no fingerprint names is stored and not reported. The
  rules and the plugin they call are in the Compose repository
  (`crowler/rules`, `crowler/plugins`); a rule's `object_name` is the key.
- The scripts the stored pages load, and the addresses the pages called
  for data, are asked once more by Amass itself (`store.readAsked` in
  `calls.go`, after the pages are stored): those on hosts in scope, over
  HTTPS on the default port, that the host's robots.txt allows, each with a
  GET (a call as the page made it, query included), paced like a page, at
  most `max_script_reads` scripts and `max_call_reads` calls a site
  (`crawler.json`). The answer is stored on the address (a call's has no
  query), and an answer of one of `call_types` is given to the secrets
  recorder (`leaks.Recorder.Record`), so what it discloses is
  `URL --discloses--> Identifier`. No body is kept. The built-in crawler
  asks the scripts of the pages it read (not of a site it handed to the
  heavier crawler); the CROWler's Recorder asks scripts and calls
  (`Recorder.ReadCalls`). Having the CROWler keep the bodies itself
  (`crawler.collect_xhr`) was measured on 2026-12-19 and cost it most of
  its pages.
- The software a page names is also stored as assets of the site's
  Service, the Service the crawl was started for (`store.software`):
  `Service --product_used--> Product`, and the `ProductRelease` too with a
  version, for what its answer's headers say, its generator names and the
  libraries it ran (`lens.PageProducts`, the lenses' own identification,
  through `product.LinkUsed`). The page keeps its property; the Service gets
  the asset, each product and version once a crawl. A Product is stored
  under its CPE name (`vuln.Catalog.CPEName`), so a product
  `vulnerabilities.json` gives none stays identified at read time only. The
  Software plugin does the same for what a probe stored on a Service.
- The screenshot a browser took of a site's start page, when the crawler
  that took it writes its images to a folder Amass is given
  (`options.crowler.images`; the CROWler takes one with its
  `crawler.source_screenshot` setting): a `screenshot` property on the
  page's URL holding the image's file name (`Recorder.Screenshot`). The
  CROWler's API gives no image, so its plugin looks in the folder for the
  name the CROWler gives a Source's image (`screenshotName`: `s`, the
  Source's number, a hash of its address, `.png`) and marks the page only
  when the file is there. Only such a name is stored
  (`semantics.ScreenshotFile`), and only a regular PNG file of that name,
  within the folder, is read (`internal/screenshot`). The Explorer's server
  names the latest one the folder holds with a page's details
  (`explore.AssetDetail.Screenshot`) and serves it at the link's
  `api/screenshot?id=` request, which names the asset and never a file.
  Amass writes nothing to the folder and removes nothing from it.
- A page's contact details, as what its File contains (`store.contacts`):
  `File --contains--> Identifier` for each email address of its `mailto:`
  links and of its text whose domain is in scope (`support.LinkEmail`, then
  dispatched with `ProcessEmailsWithSource`), and `File --contains--> Phone`
  for each number of its `tel:` links, a national number read in
  `docmeta.PhoneRegion` of the host; at most `max_contacts` of each a page.
  The contacts lens reads them as it reads a document's
  (`URL --file--> File --contains-->`). The crawl's log line counts them
  (`emails`, `phones`).
- Limits on what a page gives (`crawler.json`): a title is cut to `max_title`
  bytes; a URL longer than `max_url` (a page's own, a link, a script, a
  canonical URL, a login form's action) is not queued by the built-in crawler
  and not stored (`store.tooLong`); `support.KeptHeaders` keeps at most `max_headers`
  headers, the first by name, `max_header_values` values of each and
  `max_header_value` bytes of each value, cut at a character boundary.

## Follow-ups

- Lenses that read headers (headers, product fingerprints) read the Service's
  attributes only; they could read the URLs' `HTTPResponseProperty` too.
- Script hosts on other domains as third-party dependencies (vendors).
- A supporting related-domains signal for a link to an unattributed domain
  (never enough alone).
- Sitemap pages as seeds; endpoints named in scripts.

## Lenses that read the crawl

- headers (`headers.go`, `headers_crawled.go` and `crawled.go` in
  `internal/lens`): a host with no web service headers is judged from its
  crawled home page's `http_response`
  (`from_crawl`); every crawled answer is read for cookies without Secure or
  HttpOnly, sign-in pages (`login_form`) missing HSTS, a CSP or clickjacking
  protection (`login_page_unhardened`), and the software the headers name
  (product_fingerprints.json). A page answered 200 is also read for outside
  scripts loaded without an integrity hash (`unpinned_third_party_script`,
  scripts outside the organization's registered domains), forms that post
  outside its registered domains (`form_posts_off_site`) and forms that
  submit over plain HTTP (`form_over_plain_http`), each with an example
  page; a form's query values are hidden.
- services (`crawledSoftware`): the software each host's crawled answers
  name in their headers (`crawled`), read from up to 100 of its URLs, with
  unsupported release lines; the vulns lens checks those versions too,
  at the host's site (`https://host/`).
- exposure: a crawled page answered 200 with a password form (`login_form`)
  is a login page, labeled with the software its answer names, one per path,
  counted once with the URL-pattern matches. A crawled page's form that
  submits over plain HTTP is in `plaintext_forms`.
- web (`internal/lens/web_scripts.go`): the outside registered domains the
  crawled pages load scripts from, by pages, with the script hosts and
  whether any is loaded over plain HTTP, and how many pages load one
  without an integrity hash (`unpinned`, from `unpinned_script`). Script
  hosts never enter the footprint.
- web (`sameSites`): the hosts whose home page URL carries `same_site_as`,
  grouped by the site they repeat.
