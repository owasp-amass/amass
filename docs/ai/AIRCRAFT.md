# Corporate aircraft and merger filings

A merger or an acquisition changes an organization's attack surface, often
before its own records say so. Amass can collect two kinds of leads to one and
show them with `amass lens mergers` ([LENSES.md](../LENSES.md)):

- the merger-related filings of a US filer, which `SEC-EDGAR` reads by default
- the airports its aircraft landed at, from two sources that are **off by
  default**

A lead is for a person to check. Nothing here says that a deal is likely, and
**nothing here adds to the scope**: a company whose town an aircraft visited
has not agreed to be scanned.

## Turning it on

```yaml
transformations:
  Organization->FAA-Aircraft-Registry:
    ttl: 43200 # 30 days
  Identifier->FlightAware:
    ttl: 43200
```

FlightAware also needs a key with access to historical flights
(`AMASS_SECRET_FLIGHTAWARE_APIKEY`). In December 2026 that is its Standard tier,
with a minimum of $100 a month. A set of up to 15 flights costs $0.02, so six
months of an aircraft that flies little cost about $0.62 the first time and
$0.12 a month after that.

**The FlightAware source has not been tried against the real service yet**, only
against stand-ins of it. Tell us how it works for you.

## What each source stores

| Source | Asks about | Stores |
|---|---|---|
| `SEC-EDGAR` | An Organization that files with the SEC | Each merger-related filing of the last three years, as a `merger_filing` property of its CIK (`internal/semantics/edgar_merger_forms.json`) |
| `FAA-Aircraft-Registry` | An Organization in the footprint | Each jet or turboprop registered under its name: Organization --id--> Identifier `aircraft_registration`, with an `aircraft` property (`aircraft_registry.json`) |
| `FlightAware` | An aircraft registration | Each closed month's landings by airport, as an `aircraft_visits` property (`flight_history.json`) |

The records are in `internal/graph/aircraft.go`. The Open Asset Model has no
aircraft type, so a registration is an Identifier its organization holds.

## What the lens says

An airport is worth a look when one of the subject's aircraft landed there in the
last two closed months, none did in an earlier month that counts, and at least
one of those that landed there has three earlier months of its own
(`mergers.json`). One near an address of the subject's own is set aside. The lens
gives reasons and no score.

Only aircraft that the last registry record gives to the subject count. One that
was sold is left out, and of one that was bought only the months after the
registration to the subject count, since the earlier ones may hold the former
owner's flights.

A landing at Teterboro says little, since many companies are near it. A landing
at Bentonville says more. `airport_companies.json` lists the 42 US airports
where one large company accounts for a quarter or more of the likely reasons to
land there, and the lens names it unless it is the subject itself. The table's
`_about` says how it was made. Its weights are judgment and were checked against
no flights.

## Limits

- **It is a weak signal.** One study of 36 companies found that all 7 that were
  bought had been visited in the year before
  ([Strohmeier et al., 2018](https://lenders.ch/publications/conferences/eurosp18.pdf)),
  but it started from known deals and says nothing of false alarms. Most visits
  to a new city lead to no deal.
- **Most corporate aircraft are not seen.** About one in six US business jets is
  registered to a corporation by name; the others are held by limited liability
  companies, trustees and leasing companies. Many owners also ask not to be
  shown. No visit listed does not mean that none was made.
- **Matching is by name.** Two companies with the same name are one to the FAA
  source.

## Privacy

- Only aircraft of corporations and limited liability companies are kept. Rows of
  individuals, partnerships, co-owners and governments are dropped while the
  FAA's file is read, and the file itself, which names private owners, is not
  kept. What is kept of it has no names, since a small company is often named
  after its owner: a registrant is found by a hash of the name.
- Only landings by airport and month are stored: no flight, time or route, and
  nothing about the current month.
- An aircraft that FlightAware hides at its owner's request is left alone, and no
  other source is asked about it.
