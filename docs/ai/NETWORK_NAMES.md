# Network names

An ISP names the networks it reassigns to a customer after the customer
(EXISP-UTICA-01 for utica.edu), even when ARIN shows the customer as
"Private Customer - <ISP>" (`placeholder_organizations.json`). Two parts use
this; both read `internal/semantics/network_names.json`
(`semantics.NetworkNamesCatalog`).

- **Words and labels:** a net name's words are split at anything but letters
  and digits, compared without case (`NetworkNames.Carries`). An
  organization's label is the first label of a registered domain
  (`NetworkNames.Label`); one shorter than `min_label` or in
  `generic_labels` is never compared.
- **Search (engine, `engine/plugins/api/rdap/netnames.go`):** the
  `RDAP-Network-Names-Handler` (IPNetRecord, position 40) takes a record from
  `search.whois_server` whose name carries the label of a domain in scope. It
  builds the pattern (`NetworkNames.SearchPattern`: the name without a
  trailing serial, then `*`, at least `min_prefix` characters) and asks the
  registry once per session (`asked`) and within the IPNetRecord->Netblock
  TTL: `search.url` + pattern, the RDAP RIR search `ips?name=` (RFC 9910),
  answered as `ipSearchResults`. Each cidr0 block of at most `max_results`
  networks is stored as a Netblock with its IPNetRecord (the `netblock`
  handler's `store`). The record searched for and each one found carry the
  pattern as `net_name_search` (`semantics.NetNameSearchProperty`).
- **Evidence (lens, `internal/lens/infrastructure_netname.go`):**
  `FindRelatedInfrastructure` collects the organization's registered domains
  (`ownApexes`, from its DomainRecords) and calls `netNameNetworks`. For each
  host beneath a domain, `namedNetworks` follows host --dns_record-->
  IPAddress <--contains-- Netblock --registration--> IPNetRecord and keeps
  the records whose net name carries the domain's label:
  `ipnet-name-own-domain` (strong 0.7). `namedAlike` then finds, with one
  value search per pattern on the record (`FindByTagValue`), the records the
  registry search found, and adds their netblocks when their names carry the
  label too, witnessed by the anchored chain. A repository without value
  searches gives only the anchored networks. These netblocks are not added to
  `ownNetblocks`, so the routing signals never start from an ISP's
  maintainer through them.
