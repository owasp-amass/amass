# Probes of swept addresses

A neighborhood sweep (`support.IPAddressSweep`, budgeted in a netblock the
scope holds by `support.BudgetedSweep`) stores the addresses around a
located host so their reverse DNS names are looked up. In a netblock in
scope each of them is in scope, so an active run would send every one of
them every probe: about 24 connections an address with the default ports.
Most swept addresses are nothing. In one measured run 29,778 probes went to
about 1,200 addresses and 200 were answered or refused, and the probes were
most of the run's time.

`options.sweep_probes` says what a swept address with no DNS name gets
(`config/sweep.go`):

- `likely`, the default: `options.sweep_first_ports` (443, 80 and 22) are
  tried first, and the other ports are probed only when one of those
  accepts or refuses the connection.
- `named`: no probes.
- `all`: every port of every swept address, as before the option.

An address has a DNS name when a forward name resolves to it or its reverse
DNS lookup was answered (`addressNamed`). An address that has one, and any
address a sweep did not store, is probed on every port under every value.

## How it works (`engine/plugins/support/sweep_probes.go`)

- **The mark.** Both sweep callbacks (`dns.sweepCallback`,
  `horizPlugin.submitIPAddress`) store an address with `support.StoreSwept`,
  which in an active run whose option is not `all` adds the simple property
  `swept_by` (`graph.SweptByProp`), the sweeping source's name. The mark
  counts only when it was written since the session started
  (`sweptThisRun`), so a mark left by an earlier run changes nothing, and it
  is in the database, so another worker of the same job sees it.
- **The question.** The three handlers that probe an address
  (`http_probes`, `banner_probes`, `ssh_probes`) call
  `support.HoldSweptProbes` before they probe. The verdict is reached once
  for the session and the address, by the first handler that asks, while
  the others wait for it. A handler told to hold back sends nothing and
  does not mark the address as probed, so a later run, or one with another
  value, probes it.
- **The first ports.** `showsLife` connects to those of
  `options.sweep_first_ports` that `scope.ports` lists: plain TCP, paced
  (`PaceProbe`), through the active route and the probe gate. An accepted or
  a refused connection is a host; a port nothing answers on says nothing.
  When `scope.ports` lists none of the first ports, nothing can say the
  address is silent, and it is probed on every port.
- **A name that arrives late.** The engine works on an address once in a
  run. When the DNS plugin stores a forward name for an address
  (`dnsIP.process`), `support.LookAgainAtSwept` puts a swept address back in
  the backlog, once, unless this engine knows its probes were not held
  back. At the second look the handlers find it named and probe every port;
  those that had run in full find it done within their TTL.
- **What is left.** The three handlers run at once in the probe phase
  (`engine/registry/phases.go`), after the resolve phase has finished the
  reverse DNS lookup. A forward name stored while they run reaches only the
  handlers that have not asked yet: the address is leased, so it is not
  queued again, and a handler that already held back stays so for this run.
  The next run probes it.

## What the log shows

The session's `shared network use: probes` lines count the first-port
connections under the handler that asked first, usually
`service_discovery/http_probes.(*ipaddrEndpoint).check`, and give
`addresses_held` for each handler that held probes back (`ProbeUsage.Held`).
The SSH summary counts them as `held`.
