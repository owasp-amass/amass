# Exports

`amass export <kind>` writes what was found as records other systems read.
User documentation is in the docs repository: `usage/export.md` is the overview, and `usage/export/` holds a page for each kind of system.

- `internal/export` holds the records and their writers and imports nothing
  of Amass, so any package can produce records. `Finding` is the finding
  record (`FindingSchema`, `amass.finding/1`); `WriteFindings` writes JSON
  Lines or CSV. A CSV cell that a spreadsheet would run as a formula is
  written as text (`safeCell`). `TestColumnsMatchTheRecord` keeps the CSV
  columns and the record's fields the same.
- `attack.Report.ExportFindings` turns the findings the lenses give the
  attack-path planner into records: one for each vulnerability, else one for
  each asset named, with the assets a lens did not name counted in one more
  record. The first attack rule that reads a finding gives its severity (the
  rule's likelihood), step, tactic, techniques and fix; a finding no rule
  reads is `info`.
- `internal/lens/cli/export.go` is the command: the subject is resolved as a
  lens resolves it, and `-o` writes a file with mode 0600. `amass export` is
  a group of `internal/lens/cli` with its own flags (`exportOps`).
- `internal/export/send.go` sends findings to a system (`-to`): `Sender`,
  made by `NewSender` from the system's settings and its one secret. Splunk
  is sent event objects at the HTTP Event Collector, Elastic a bulk request
  (whose answer is read for refused documents, since it answers 200 either
  way), Sentinel a JSON array through the Logs Ingestion API after a
  client-credentials sign-in. Requests carry `sendBatch` findings; an address
  must be https unless it is this machine; an error names the host, the
  status and the start of the answer, never the authorization. The tests use
  `httptest` servers.
- The settings are `options.export.<system>` (`config.ExportSettings`;
  `loadExportSettings` refuses a setting named like a secret). The secret is
  `secrets.Value` of the `export` credential set, then the environment. The
  set keeps it out of `secrets.Fill`, which gives enumerations the shared
  set's credentials. `exportSender` in `internal/lens/cli/export.go` joins
  the two before the database is read.
- `internal/ai/mcp/export_tool.go` holds the assistants' tools,
  `export_findings` and `export_changes`, and `export_inventory_tool.go`
  holds `export_inventory`: the same records, bounded, returned to the
  assistant. They are read-only and have no sender.
- `Change` is the change record (`ChangeSchema`, `amass.change/1`), in
  `internal/export/change.go`. The changes lens counts changes in groups and
  keeps a few examples; asked to (`lens.WithEveryChange`), it also keeps
  every change in `ChangesReport.All`, and `ChangesReport.ExportChanges`
  (`internal/lens/changes_export.go`) makes the records. People and mail
  addresses are counted there, never named (`namesAPerson`).
- `Record` is what `Finding` and `Change` have in common, so that one
  writer (`Write`) and one sender serve both. A sender sends a kind other
  than findings with that kind's own settings (`changes_index`,
  `changes_sourcetype`, `changes_stream`): `Sender.setting`. Sentinel
  refuses changes without `changes_stream`, because a stream feeds one
  table.
- `internal/inventory` reads an asset inventory and compares it with what
  Amass holds. It imports only `internal/export`, so it knows assets as
  kinds and keys. `kinds` is the table: each kind's OAM type, the headers
  that name its column, whether it is matched by name (`approximate`) and
  the function that turns a value into its key (`NameKey`, `AddressKey`,
  `ServiceKey` and so on). `Read` reads CSV or JSON, finds the columns
  (`findColumns`; `-columns` overrides) and turns each row into items
  (`rowItems`). `Reconcile` compares a `File` with a `Held` and returns
  `export.Difference` records and a `Summary`. Its rules: a kind is compared
  only when the file lists it; a name and a domain with one key are one
  asset; a located kind (name, address, network, service, URL) that Amass
  does not hold and that is under none of the subject's domains or networks
  is outside the subject; an asset known only through another
  (`Item.Derived`) can be matched and is never reported as the subject's.
  A product's version (`Item.Version` from the file, `Item.Versions`
  from Amass) and a certificate's expiry (`Item.Expires`, read by
  `ParseDate`, which leaves a date with slashes unread) are compared when
  both sides give them: `versionAmong` takes "1.24" and "1.24.0-1" as
  the same, and expiry times 36 hours apart or less are the same.
- `lens.FindInventory` (`internal/lens/inventory.go`) says what Amass holds: it
  walks the controlled footprint as the changes lens does and maps each asset to
  an item by its type. Services are not in the footprint (a port relation does
  not pass control), so each host's own `dns_record` and `port` relations are
  read for where a name points and what listens, and each service's
  `certificate` and `product_used` relations for what is behind it. A product is
  one item that carries every version its stored releases name (`ProductRelease`
  "nginx 1.18.0": `inventory.VersionOf`) and that each service's headers or
  banner name (`identifyProducts`: a product only a service names is an item
  with no asset ID), and a certificate its `not_after`. `ExportAssets` writes
  them as `version` (separated by commas) and `expires`, which `inventory.Read`
  reads back. Of the systems, ServiceNow reads `version` from `cmdb_ci_spkg` and
  `serial_number` and `valid_to` from `cmdb_ci_certificate` when `tables` names
  them (those tables with `sysparm_display_value=all`, so a date is read as
  stored, in UTC; a record's own table replaces its parent's row), and Jira
  Assets reads `version_attribute` and `expires_attribute` (the expiry as
  stored, not as shown). NetBox keeps neither. People, contacts, phones and
  street addresses are never mapped; an account is taken by its number, never a
  user name. `InventoryReport.ExportAssets` makes the `export.Asset` records.
- `amass export inventory` and `amass reconcile` are in
  `internal/lens/cli/export_inventory.go`; `runExport` in `export.go` reads
  the request for every export. `amass reconcile` (`reconcile.go`) runs the
  `export-reconcile` operation with only the flags it reads (group
  `reconcile` in `cli.go`); `amass export reconcile` stays, the same
  operation under the export group. The reconcile summary goes to the
  error stream. A test writes an inventory and reconciles it with itself:
  it must report nothing.
- `amass export run` (`export_run.go`) does the deliveries
  `options.export.run` names (`config.ExportRun`: export to a system or a
  list; the loader accepts it beside `scope`), in `runOrder` (records,
  documents, report tools, tickets, alerts last). Each step is the export
  alone: `connectExport` then `runExport`, from a base request with the
  subject, limits, `-since`, `-min-severity` (kept for alerts, tickets
  and the report tools only) and `-apply`. Alerts are one step to every
  destination. Without `-apply` a step that previews itself runs as is;
  one that sends at once is connected (so a missing setting or secret is
  found), then run with its sender off into a counter: "Would send N
  records to splunk". A failed step is printed and the rest run; the run
  returns an error naming each. `-to`, `-o` and the reconcile flags are
  refused.
- `amass export run -watch` (`export_watch.go`) follows the collection
  runs (`graph.RunReader`; every engine session is one, tool `amass`)
  every `watchEvery` (a minute), reading those started in the last 30
  days. Each run of status `finished` that ended after its place, oldest
  first, gets `exportRunner.runAll` for each FQDN of its scope (`-d` and
  `-org` are refused), with `-timeout` per domain and the journal's
  admitted domains read again each time. Its place is `export-run.json`
  beside the review journal: the last end delivered for and the runs that
  ended at that moment; the first start is now. A failed domain is said and
  not retried. SIGINT or SIGTERM stops it. The compose `deliver` service
  (profile `deliver`) runs it with `-apply`.
- `amass export check` (`export_check.go`) makes every system an export
  sends to or reads from as that export would (`checkable`: the SIEMs,
  the systems of record, the accounts, the alert and ticket
  destinations, TAXII, OpenCTI, MISP, DefectDojo, SysReptor and
  Faraday), from `options.export` and the export credential set. One
  that cannot be made and has no settings is not set up and only
  counted, unless `-to` names it. One that is made is asked, when its
  client has `Check(ctx) error` (a read that changes nothing: TAXII's
  API root, OpenCTI's `me`, MISP's version, a repository or a project,
  Jira's `myself` and project, a NetBox prefix, Cloudflare's token
  verify, one Route 53 zone, EC2's regions, Azure's subscription, a
  Google sign-in, Faraday's workspace); the others (a chat channel, a
  SIEM's collector, PagerDuty, a webhook) can only be reached by sending
  and are only made ready. The sources wrap their clients, so each says
  `Check` through `checkOf`. The command fails when one set up or named
  is not usable, so that a script can tell; it writes text, or JSON
  Lines with `-format jsonl`.
- `-scan <file>` reads a scan's results in place of an inventory
  (`readScanFile`, `internal/inventory/scans`): Nuclei's JSON Lines or
  JSON array (`host`, `ip`, `port`, `matched-at`), a Nessus file (each
  `ReportHost`'s `host-ip` and `host-fqdn`, and each `ReportItem` port
  but 0), or a Greenbone or OpenVAS report (each `result`'s host, its
  `hostname` and a port written `443/tcp`; `general/tcp` is the host),
  told apart by how the file begins and its root element. What it gives
  is what the scan reached, as rows the inventory reader reads: a name
  with the address it was reached at, and a service on the address (or
  on the name when there is none). No finding is kept: compared, a name
  the scan reached that Amass never stored is `not_seen`, and one Amass
  holds that the scan never reached is `unknown_to_inventory`, a gap in
  its coverage. Amass never starts a scan.
- The graph explorer reads a differences file in the page
  (`internal/viz/explorer/explorerdiffs.js`, loaded when one is opened from
  File > Open differences...): JSON Lines, a JSON array or CSV with a header
  row, records of `amass.difference/1` (or with no schema, as `-columns`
  writes). The Reconcile window lists them by `difference`; `asset_id` is
  the drawn asset's ID. Drawn assets the file names get a dashed outline
  by kind (`DIFF_RINGS`: dangling, disagree, unknown; classes `diff<kind>`),
  applied as assets are added. In 3D the same colours are a dashed sprite
  ring (`haloOf` gives a node's `halo`: a difference first, then the new
  ring, `NEW_RING`); `#graph3d` says what is ringed in `data-ringed`. Nothing is sent to the server or
  stored.
- `-from` names an `inventorySource` (`reconcile_accounts.go`): a system
  of record, which is also one, or an account that is only read. The
  accounts are `route53` and `cloudflare` (`reconcile_accounts.go`),
  `azure-dns` and `google-dns` (`reconcile_clouds.go`), and the public
  addresses `aws-ips`, `azure-ips` and `google-ips` (`reconcile_ips.go`),
  each signing in as the same provider's zones do (`awsKey`,
  `azureClient`, `googleClient`), made by
  `newAccountSource` from `options.export.<name>` (the settings
  `accountSettings` lists for each: `zones` or AWS `regions`, separated
  by commas, and Azure's `tenant` and `subscription` and Google's
  `project`) and the export credential set. The address sources give
  `inventory.AddressInventory`, which marks the file `Owned`: `Reconcile`
  takes each of its addresses and networks as the subject's, so one
  Amass does not hold is `not_seen` wherever it is, not outside the
  subject. They say on the error stream how many addresses are held and
  attached to nothing.
- The dangling check (`reconcile_dangling.go`, `inventory.Dangling`):
  an address source is a `rangedSource`, naming its provider's key in
  `cloud_providers.json`. `providerRanges` downloads that provider's
  published list (following an Azure page's link to the file) and keeps
  only the ranges a customer's addresses come from (`customerService`:
  AWS's `EC2`; all of Google Cloud's; Azure's regional `AzureCloud` tags,
  less every tagged service's ranges, whose shared fronts no account
  holds). `Dangling` takes each name of the subject seen in the time
  compared and each address its own A or AAAA records give it (the
  inventory lens records `dns_record` edges from the name alone, so an
  alias target's addresses are not the name's), and reports an address
  of those ranges that the account neither lists nor holds in a prefix
  as `unknown_to_inventory` with the reason `dangling_address`: the names
  as what Amass says, the provider, region and service as what the
  inventory says. When the list cannot be read the comparison stands and
  the error stream says the check was not made; `fetchRanges` is the
  package variable a test replaces. Each reads a snapshot of zones and records and
  gives it to `inventory.ZoneInventory` (`internal/inventory/zones.go`):
  each zone a domain, each record's name a name, and an address record's
  address that name's address. What a record names (a CNAME target, an
  MX host, an alias target) is another party's and is left out; a
  Cloudflare proxied record and a Route 53 or Azure alias are names
  without an address, since what they answer with is the provider's
  (`valueRecords`). A source with
  something to say of what it left out (`sourceNotes`: Route 53's and
  Google's private zones, Cloudflare's proxied records) says it on the
  error stream.
- `internal/inventory/route53` reads Route 53 on the standard library
  alone: `ListHostedZones` by marker and `ListResourceRecordSets` by the
  next name, type and identifier, a request at least 250 ms apart (Route
  53 allows five a second), XML answers. Names are read back from Route
  53's octal escapes (`\052` is `*`). Requests are signed by
  `internal/awsauth`, Signature Version 4 from an access key, checked
  against the published test suite's `get-vanilla` case. The key is the
  secret `Route53` `apikey` and `secret`, or else `AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`.
- `internal/inventory/cloudflare` reads Cloudflare on the standard
  library alone: `/zones` and `/zones/<id>/dns_records` by page, with the
  API token (secret `Cloudflare` `apikey`) as a bearer token. A refusal
  reports Cloudflare's error codes and messages, never the token.
- `internal/inventory/azure` reads Azure on the standard library alone.
  It signs in as an application with the client-credentials grant
  (secret `AzureDNS` `username`, the client ID, and `secret`) for the
  management API's `.default` scope, once, and lists
  `Microsoft.Network/dnszones` in the subscription and each zone's
  `recordsets`, API version 2018-05-01, a record set's name being its
  `fqdn` (`dns.go`), and `publicIPAddresses` and `publicIPPrefixes`, API
  version 2023-09-01, an address being attached when it has an IP
  configuration or a NAT gateway (`ips.go`). Private DNS zones are another resource type and are never
  listed. A `nextLink` is followed only on the management endpoint, so
  the token goes nowhere else; the tenant and subscription may hold no
  path characters.
- `internal/inventory/gcloud` reads Google Cloud on the standard
  library alone. It signs an RS256 assertion with a service account's
  JSON key (PKCS #8 or #1) for one read-only scope, Cloud DNS's or
  Compute Engine's (`New` refuses any other), an hour long, and trades it for an access token at Google's token address,
  never the key's own `token_uri`. The key is the secret `GoogleDNS`
  `secret`, or else the file `GOOGLE_APPLICATION_CREDENTIALS` names; a
  user's credentials are refused. It lists `managedZones` and their
  `rrsets` by page token, and counts the zones whose visibility is
  private (`dns.go`); and the `aggregated` `addresses` (external ones),
  `instances` (each interface's `natIP` and `externalIpv6`) and
  `forwardingRules` (an `EXTERNAL` scheme), every region at once
  (`ips.go`).
- `internal/inventory/ec2` reads EC2's Query API, signed by
  `internal/awsauth` for each region's own endpoint: `DescribeRegions`
  from us-east-1 when no regions are named, then in each region
  `DescribeAddresses` and `DescribeNetworkInterfaces` (a thousand a page,
  by `NextToken`), an interface's public addresses being its
  association's, each private address's association's and its IPv6
  addresses. An Elastic IP that is attached is listed once, as one. A
  region's name must be a host name's label.
- `internal/inventory/netbox` is the NetBox connector, on the standard
  library alone. `Client.Read` pages through `ipam/ip-addresses`,
  `ipam/prefixes` and `ipam/asns` by offset (never by the `next` address
  NetBox names, so a request only goes to the address configured) into a
  `Snapshot`; `Snapshot.Inventory` gives it to the same reader a file
  goes through, with only the fields compared (NetBox's own `url` field
  would read as a web address). `Wanted` turns an `inventory.Held` into a
  `Plan`; `Plan.Missing` keeps what NetBox lacks and adds the DNS names
  to fill; `WriteFiles` writes the import CSVs and `Client.Apply` posts
  the creations and patches the fills, a hundred a request. There is no
  code path that deletes or replaces. A token beginning `nbt_` is sent as
  `Bearer`, any other as `Token`. The command side is
  `internal/lens/cli/export_netbox.go`; `exportRequest.check` refuses the
  combinations that make no sense before anything is read.
- `internal/inventory/servicenow` is the ServiceNow connector, on the
  standard library alone. `Client.Read` pages through the Table API
  (`cmdb_ci` unless tables are named) in the order of `sys_id`, with
  references as display values, into a `Snapshot`; `Plan.Missing` keeps
  the names, addresses and networks no record has; `Client.Apply` gives
  them to the Identification and Reconciliation Engine
  (`identifyreconcile`), each with `sys_object_source_info`, and counts the
  operations the engine reports. There is no Table API write: it would
  skip identification. The class names are defaults nobody has run
  against a live instance here; they are settings for that reason.
- A system of record is an `inventorySystem` in
  `internal/lens/cli/export_systems.go` (`read`, `writeFiles`, `push`),
  listed in `inventorySystems` by the name `-from`, `-to` and `-format`
  take. `netboxSystem` and `servicenowSystem` adapt the two packages. A
  new system is a pure package, an adapter and an entry in that map; its
  tests run the adapter against an `httptest` stand-in.
- `internal/inventory/jiraassets` is the Jira Service Management Assets
  connector (the cloud API), on the standard library alone. A `Mapping`
  says which object type, by number, holds a kind and which attribute
  names it. `Client.Read` looks the attributes' numbers up
  (`objecttype/{id}/attributes`), pages through the type's objects
  (`object/aql`) and gives them as rows of `kind` and `asset`;
  `Snapshot.Missing` keeps what has no object; `Client.Apply` posts
  `object/create`, one object a request. An object type's ID must be a
  number, since it is written into the query.
- `internal/export/stix` writes a subject's asset and finding records as
  one STIX 2.1 bundle (`stix.Build`), on the standard library alone. An
  observable's ID is the version 5 UUID STIX 2.1 defines for it, over the
  canonical JSON of its ID-contributing properties in the observables'
  namespace; `TestObservableIDs` holds values made with the OASIS reference
  library (`stix2`). Every other ID is a version 5 UUID in Amass's own
  namespace (`derivedID`), so that a second export is the same objects; the
  OASIS validator warns that such an ID is not version 4, which the
  standard only recommends. `kindOfType` says which asset types have an
  object: a type that is not there is never named. A finding names a
  service by its port and the host it is reached through, and
  `serviceLabel` writes that as the inventory writes a service. To check a
  change against the validator:
  `AMASS_STIX_SAMPLE=/tmp/b.json go test -run TestSample ./internal/export/stix`,
  then `stix2_validator /tmp/b.json` (pip package `stix2-validator`).
- `lens.WithOrigins` asks `FindInventory` for the autonomous system that
  announces each address and network (`InventoryReport.Origins`), which
  the bundle writes as `belongs-to`. It costs a read or two for each, so
  only the bundle asks.
- `internal/export/taxii` adds a bundle's objects to a TAXII 2.1
  collection (`Client.Add`): it asks the API root for `max_content_length`,
  packs the objects into envelopes no larger, and reads each status
  resource for what was stored, pending and refused. The command side is
  `internal/lens/cli/export_stix.go` (`exportSTIX`, `stixPusher`,
  `delivery.deliverBundle`); `-to taxii` is not a `Sender`, which sends
  records.
- `internal/export/misp` writes a subject's assets and findings as one
  MISP event (`Build`, `event.go`) and puts it into MISP (`Client.Put`,
  `client.go`). The event's UUID is the version 5 UUID of the subject in
  Amass's MISP namespace (`EventUUID`), and each attribute's of the
  subject, its type, value and comment, so a second run is the same event
  with the same attributes. `Put` asks `/events/view/<uuid>`: when MISP
  does not hold it (404, or 403 "Invalid event" on older releases) it
  posts `/events/add`, otherwise `/events/edit/<uuid>`, which adds the
  attributes MISP lacks and keeps those it holds; nothing is removed or
  published. The key is sent raw in `Authorization`, as MISP takes it.
  Every attribute has `to_ids` off and takes the event's distribution
  (5); the event's is `options.export.misp.distribution` (0 when not
  set; 4 needs `sharing_group`, `ReadOptions`), and its tag the -tlp mark
  (`stix.Mark`), none for `none`. Names are `hostname`, domains `domain`,
  addresses and networks `ip-dst`, services `hostname|port` or
  `ip-dst|port`, an autonomous system `AS`, web addresses `url`, and
  software, certificates and buckets `text`; people, accounts and
  organizations are not written. A finding is a `text` attribute in
  `Other`, and the CVE it rests on a `vulnerability`. The command side is
  `internal/lens/cli/export_misp.go` (`exportMISP`, `newMISPInstance`);
  `subjectRecords` in `export_stix.go` reads the assets and findings for
  both a bundle and an event.
- `internal/export/opencti` gives a bundle to OpenCTI as its connectors
  do, through its GraphQL endpoint (`<url>/graphql`, the API token as a
  bearer token): `registerConnector` once a run, as an `EXTERNAL_IMPORT`
  connector named OWASP Amass with the configured `connector_id` or
  `DefaultConnectorID`, then `stixBundlePush` of a thousand objects a
  bundle, each bundle with a random ID and the objects' own, stable IDs.
  OpenCTI answers a refusal with 200 and `errors`, which `call` reports
  as one. It is a `bundlePusher` like the TAXII client, so
  `deliverBundle` sends to either; every object pushed is pending, since
  the platform's workers ingest them later. `-to opencti` is made in
  `connectExport` (`openctiPusher`) and only `amass export stix` takes
  it.
- TLP:AMBER+STRICT and TLP:CLEAR are marks of TLP 2.0, which STIX 2.1
  carries through the extension OASIS publishes
  (`extension-definition--60a3c5c5-...`, in its common objects
  repository, where the marks' IDs were read). `amber+strict` is written
  as that extension's marking definition; `clear` is written as the
  standard's own `white`, which every platform reads.
- `internal/export/naming.go` holds what the formats that name a
  finding's asset share: `TypeKind` (the types that may be named at all;
  a person's is not), `ServiceLabel` (a finding names a service by its
  port and the host it is reached through; this writes it as the
  inventory does), `IsService`, `ServiceHost` and `WrittenKind`.
- `internal/export/sarif` writes findings as a SARIF 2.1.0 log
  (`sarif.Build`), on the standard library alone: a rule for each
  lens/kind and for each CVE (a CVE as the rule's ID is what importers
  read as a vulnerability ID), a result for each record, located at the
  asset as a URI reference (`assetURI`) and named as a logical location,
  with a `partialFingerprints` entry `amassFinding/v1`. `security-severity`
  is set only from a CVSS score. A `fix` object needs a change to a file,
  so the fix is in the rule's help and full description. To check a
  change against the schema:
  `AMASS_SARIF_SAMPLE=/tmp/a.sarif go test -run TestSample ./internal/export/sarif`,
  then validate it with `sarif-schema-2.1.0.json` of the OASIS
  repository, formats checked.
- `internal/export/defectdojo` imports a log (`Client.Import`): it posts
  `reimport-scan` with the product's and engagement's names and the test
  title `OWASP Amass: <subject>`, and on 404 (no such test) posts
  `import-scan`, which makes the test. It always sends
  `close_old_findings`, since DefectDojo's reimport closes by default,
  and sends `auto_create_context` only when `create` is set. What is here
  was written against DefectDojo's source (its SARIF parser and import
  serializers), not a running instance: the parser takes a finding's
  title from the result's message, its severity from the level (`note` is
  Info, anything unknown Medium), its file path from the location's URI
  and its unique ID from the fingerprint. The command side is
  `internal/lens/cli/export_sarif.go`.
- `export.Identify` (`naming.go`) gives every finding its asset as it may
  be written, its rule and its fingerprint; SARIF's `partialFingerprints`
  and an alert's identity are the same value. `TestIdentify` pins one, so
  that a release does not change what was already sent under it. Give it
  every finding of a subject before any is left out: a finding about an
  asset that is not named is told apart by its place.
- `internal/export/alert` makes the findings into the items people are
  told (`alert.Items`) and keeps the memory of what each destination was
  told (`alert.Memory`: `alerts.json` beside the review journal, written
  through a temporary file, mode 0600). `alert.Post` sends JSON and never
  repeats the address in an error: a webhook's address is its secret. The
  destinations are packages under it, each with `Send` and `Resolve`:
  `slack` (an incoming webhook, mrkdwn with `&`, `<` and `>` as entities),
  `teams` (a Workflows webhook: an Adaptive Card in a `message` envelope,
  Markdown's characters escaped) and `pagerduty` (Events API v2, one
  `trigger` a finding with the fingerprint as `dedup_key`; `resolve` only
  when the setting allows), `soar` (Splunk SOAR's REST API with the
  `ph-auth-token` header: `POST /rest/container` with one artifact a
  finding, the fingerprint as `source_data_identifier` of both, so a
  duplicate is refused with `existing_container_id` and taken as sent;
  `Resolve`, when `resolve` is set, finds the containers by identifier and
  label and posts `status: closed`; `Check` reads one container), and
  `webhook`, for an automation platform:
  JSON of schema `amass.alert/1` (`event` findings or resolved, fifty
  findings a request, the fingerprints of those gone), signed with the
  secret `Webhook apikey` (at least 16 characters) as
  `X-Amass-Signature: sha256=<hex of HMAC-SHA256(key, timestamp + "." +
  body)>` beside `X-Amass-Timestamp` (Unix seconds), `X-Amass-Event` and
  `X-Amass-Delivery`, a hash of the event, the subject and the
  fingerprints, the same for the same findings so that a receiver can
  drop what it took. Its address is the secret `Webhook secret`, never
  repeated in an error. The command side is
  `internal/lens/cli/export_alerts.go`: `alertRun.announce` previews
  without `-apply`, sends at most `maxAlerts` a run, marks what went as it
  goes, and takes nothing to be gone when a lens did not finish. `-to`
  may name several destinations separated by commas (`alertTargets`):
  each is made before any is sent to, then `exportAlerts` runs
  `announce` once for each under its own memory key, and joins the
  errors of those that failed without stopping the rest. A new
  destination is a package and an entry in `alertMakers`.
- `ticket/github` and `ticket/gitlab` keep tickets as issues of a GitHub
  repository (`/repos/<owner>/<name>/issues`, a Bearer token, API
  version 2022-11-28; GitHub Enterprise Server by `url`) or a GitLab
  project (`/api/v4/projects/<path, its slash escaped>/issues`, the token
  as `PRIVATE-TOKEN`). Each finds the issue labeled with the ticket's key
  (`labels=<key>`, open or closed; GitHub's list holds pull requests,
  which are passed over), creates one labeled `amass` and the key,
  comments (`/comments`, `/notes`), and with `close: true` closes it
  (`state: closed` as `completed`, `state_event: close`). The text is
  `ticket.Markdown`: every Markdown character and every character that
  starts a site reference (`@`, `#`, `!`, `~`, `:`) escaped, and each
  listed asset a code span, so what other parties wrote makes no
  mention, link or reference.
- `internal/export/ticket` groups the findings into tickets, one a rule
  (`ticket.Tickets`): `Key` is `amass-` and a hash of the subject and the
  rule, `State` a hash of the affected assets. `ticket/jira` keeps them
  as Jira issues: it finds the issue labeled with the key
  (`POST /rest/api/3/search/jql`; the older search is removed, and the new
  one can lag a write by a moment), creates it (`POST /rest/api/3/issue`,
  the description in Atlassian's document format with every piece as
  plain text) and comments (`.../comment`). With `deployment:
  datacenter` it uses Jira Data Center's REST API 2 instead
  (`POST /rest/api/2/search`, `/rest/api/2/issue`), whose text is wiki
  markup: `plainWiki` writes every character the markup could read as
  formatting, a link, a macro, a mention or a smiley as a character
  reference, and the dot of a line starting `h1.` or `bq.`. The account
  is a personal access token sent as Bearer, or a username and password
  as Basic (`authorization`). `servicenow.Tickets`
  (`internal/inventory/servicenow/incident.go`, on the CMDB connector's
  client) keeps them as records of a table, by default `incident`, found
  by `correlation_id`, with changes as `work_notes`. Neither edits or
  moves anything, and a test of each lists the only requests made.
  Closing is off unless set: `Closes()` reports it, and `Close` writes the
  comment and closes in the system's own way (Jira: `close_transition`,
  matched against `GET .../transitions` by name or target status before
  the comment, then `POST .../transitions`; ServiceNow:
  `ticket_close_state` and `ticket_close_code`, one PATCH with
  `work_notes`, `state`, `close_notes` and `close_code`). `ticketRun.gone`
  closes a ticket that is not closed already, and `keep` marks each
  ticket's `Closes` so that its text says so.
  The command side is `internal/lens/cli/export_tickets.go`:
  `ticketRun.keep` asks the system for each ticket (a preview too),
  creates at most `maxTickets` a run, comments when `State` differs from
  what the memory holds (`alert.Memory.Value`), takes a ticket it has no
  memory of as it is, and comments once when a rule's findings are gone.
  A new ticket system is a `ticketer` and an entry in `ticketMakers`.
- `internal/export/engagement` reads an engagement's scope file
  (`engagement.Read`, YAML with `name`, `from`, `until`, `in`, `out`; an
  unknown key is refused) and gives a verdict on a host name, an address
  and a network (`Scope.Host`, `Address`, `Network`: `In`, `Out` or
  `Unlisted`). An entry `a-b` (two addresses of one version, the first
  not after the last) becomes the fewest networks that cover exactly that
  range (`rangeNetworks`), so the verdicts and `Excluded` treat it as
  those networks. A nil `Scope` allows everything; `Open` refuses a time
  outside the dates. `internal/export/targets` turns the inventory lens's
  items (`inventory.Held`) into a target list (`targets.Build`): the
  kinds `-include` names, an address the subject does not hold left out
  with `Options.Own`, a service by its last-seen time, each held to the
  scope, and a count of what was left out by reason. Both packages are
  pure. What each export that aims other tools holds is made by
  `internal/aim` (`aim.Targets`, `aim.Navigator`, `aim.BloodHound`, each
  giving an `aim.Made`: how to write it, what it holds, what was left
  out), which reads the lenses and is used by the command line and by
  the MCP tools alike, so the two cannot differ. The command side is
  `internal/lens/cli/export_targets.go`: `exportRequest.readScope` reads
  the file `-scope` names, or else `config.ExportScope`
  (`options.export.scope`, the one setting there that is not a system),
  in `connectExport`, before the database is read, and
  `delivery.deliverAimed` writes what was made. `aim.Targets` asks the
  inventory for origins only when the scope names an autonomous system.
  Only the exports that aim other tools at a subject read the scope:
  they are the entries of `aimedOps`.
- `amass export nmap`, `burp` and `zap` write the same targets in those
  tools' formats, through `aim.Targets`. `targets.List.Endpoints` are
  the list's services, each with the addresses it can be listed under;
  `internal/export/nmap` groups them by address and writes Nmap's XML
  (`nmap.Build`, valid against Nmap's DTD:
  `AMASS_NMAP_SAMPLE=/tmp/a.xml go test -run TestSample ./internal/export/nmap`,
  then `xmllint --noout --dtdvalid nmap.dtd /tmp/a.xml`), with what the
  services lens knows of each service (`nmapFile` of `internal/aim`).
  `internal/export/burp`
  and `internal/export/zap` turn the list's lines into one rule a host
  (`burp.Build`, the layout of a scope Burp saved; `zap.Build`, the file
  ZAP's own export writes), and `engagement.Scope.Excluded` into exclude
  rules. A new format for other tools is a package, a format of
  `aim.Targets` (`aim.Formats`, `aim.CheckKinds`), and an entry in
  `aimedOps` and `targetFormats`.
- A STIX attack pattern is written in the kill-chain phases of the
  technique's own tactics (`stix.Input.Tactics`, from
  `attack.Catalog.TechniqueTactics`, which reads
  `internal/semantics/attack_techniques.json`), never in the tactic of
  the step that cites it; a tactic cited by ID is not written.
- `amass export bloodhound` writes a BloodHound OpenGraph payload
  (`internal/export/bloodhound`): `bloodhound.Build` takes the
  inventory's items, the target list of what of them is allowed
  (`targets.Build`, with its endpoints), the origins and the findings
  with what each may be called. A node's ID is `bloodhound.ID`, a hash of
  its kind and key (BloodHound allows no colon in one); kinds and edges
  are prefixed `Amass_`, and `metadata.source_kind` is `Amass`. A name
  or an address carries `held`: a finding's host that is no node yet is
  added by `about`, held or not by what the inventory says, and an
  address the target list left out is not added (the finding is then on
  the subject). Check a
  sample against the schemas in BloodHound's source
  (`packages/go/chow/payload/jsonschema`):
  `AMASS_BLOODHOUND_SAMPLE=/tmp/g.json go test -run TestWrite ./internal/export/bloodhound`.
  Every finding also has an `Amass_HasFinding` edge from its asset, so
  that a path can end at it; it exists only in the file. The extension
  definition (`bloodhound.NewDefinition`, `-definition`, written by
  `writeDefinition` before the database is opened) declares every kind
  under the namespace `Amass`, marks `Amass_Holds`, `Amass_ResolvesTo`,
  `Amass_Exposes` and `Amass_HasFinding` traversable, and adds panels
  (Go templates over a node's properties) and read-only saved queries.
  `TestDefinition` checks it the way BloodHound's
  `GraphExtensionInput.Validate` does (namespace prefixes, panel keys,
  hex colours, declared environment) and renders every panel; check it
  against BloodHound's OpenAPI payload schema
  (`packages/go/openapi/src/schemas/model.graph-extension.payload.yaml`)
  with `AMASS_BLOODHOUND_DEFINITION=/tmp/d.json go test -run TestDefinition ./internal/export/bloodhound`.
  `aim.BloodHound` makes it; `namedFindings` and `inScope` of
  `internal/aim` read the findings and hold them to the scope for it and
  for the Navigator layer.
- `amass export navigator` writes the findings as an ATT&CK Navigator
  layer (`internal/export/navigator`, layer format 4.5): an entry for
  each technique, scored by its most severe finding, with no tactic of
  its own, since a technique's tactics change between ATT&CK versions
  and an entry under a tactic the technique has left is not shown. Load
  a sample with MITRE's library to check it:
  `AMASS_NAVIGATOR_SAMPLE=/tmp/l.json go test -run TestWrite ./internal/export/navigator`,
  then `Layer().from_file("/tmp/l.json")` of `mitreattack.navlayers`.
  `aim.ScopedFindings` holds findings to the scope:
  `export.HostOf` gives the host a finding is about and
  `targets.NewJudge` the scope's verdict on it, with what the inventory
  knows of where names point; a finding about no host is kept.
- `amass export wordlist` writes the subject's own words
  (`internal/export/wordlist`): `wordlist.Build` takes the names and
  the web addresses the target list allows (`targets.Build` with names
  and urls, so the scope holds) and the subject's domains
  (`inventory.Held.Domains`). A label is what of a name comes before the
  longest of those domains it is under; a path's words are its decoded
  segments. A segment after one in `people`, or that begins with `~` or
  holds an `@`, is counted in `LeftPerson` and never written.
  `aim.Wordlist` makes it for the command (`exportTargets`) and the
  `export_wordlist` tool.
- `amass export sysreptor` writes the findings for a SysReptor pentest
  report (`internal/export/sysreptor`). One report finding is one
  `ticket.Ticket`: the grouping tickets use, a rule or a vulnerability
  with the assets it affects (`aim.reportTickets`, every severity unless
  `-min-severity`). `sysreptor.Build` fills SysReptor's predefined
  finding fields (`title`, `severity`, `summary`, `description`,
  `recommendation`, `affected_components`, `references`) and no `cvss`;
  `sysreptor.Write` is the list `reptor finding` reads. Collected text is
  written with `&`, `<` and `>` as entities, since SysReptor renders the
  fields. `-to sysreptor` adds to a project (`sysreptor.Client`: `GET`
  and `POST /api/v1/pentestprojects/<id>/findings/`, a Bearer token):
  `addFindings` (`export_sysreptor.go`) creates the findings whose key
  (`ticket.Key`, the last line of the description) no finding of the
  project carries, only with `-apply`, and never changes one that is
  there. The command is one of `aimedOps` (held to the scope) and of
  `reportOps`, the exports that may go to their own tool. Reference
  addresses come from `export.VulnerabilityURL` and
  `export.TechniqueURL`, which the SARIF log and the STIX bundle use
  too. Write a sample with
  `AMASS_SYSREPTOR_SAMPLE=/tmp/f.json go test -run TestSample ./internal/export/sysreptor`.
- `amass export faraday` writes the findings for Faraday
  (`internal/export/faraday`), which keeps a vulnerability on a host or
  a service: `faraday.Build` places each finding on the host
  `export.HostOf` gives, and on a service when the finding names one
  (`export.ServiceParts`); a finding about no host is counted in
  `Report.NoHost` and left out. `Report.WriteCSV` is the CSV Faraday's
  importer reads (its list cells are Python lists, which a JSON list of
  strings is), and `Client.Send` posts the same hosts to
  `/_api/v3/ws/<workspace>/bulk_create` after signing in as Faraday's
  own command line does (`POST /_api/login`, `GET /_api/v3/token`, then
  `Authorization: Token`). `sendReport` (`export_faraday.go`) sends only
  with `-apply`; without it `Client.Check` signs in and asks for the
  workspace. To check that Faraday's importer reads the CSV as what is
  sent: `AMASS_FARADAY_SAMPLE=/tmp/fs go test -run TestSample ./internal/export/faraday`
  writes `amass.csv` and `hosts.json`; read the first with the
  `faraday_csv` plugin of `faraday-plugins` and compare its hosts with
  the second (no difference with faraday-plugins 1.32.0).
- `connectExport` (`internal/lens/cli/export_connect.go`) makes what an
  export sends to and reads from before the database is read; a new
  destination is a case there and a check in `exportRequest.check`.
- Every setting of `options.export` has a commented example in
  `resources/config.yaml` and an entry in
  `internal/semantics/config_catalog.json`, which
  `TestCatalogCoversTheConfig` asks for by name. A new system adds both.
- A new kind of asset is an entry in `inventory.kinds` with its key
  function, a case in `inventoryCollector.asset`, and a row in the user
  documentation's tables.

A new kind of export is an entry in `exportOps`, its help in `commandHelp`,
a case in `run`, and its record or format in `internal/export`. A new
system to send to is a name in `Destinations`, its settings in
`settingNames`, its secret's field in `CredentialField` and a case in
`Sender.Send`.
