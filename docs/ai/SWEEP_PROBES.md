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
- **When the first ports are tried.** In the background, one address each
  `options.sweep_first_pace_ms` (`sweep_first_ports.go`; see "Why the first
  ports are paced" below). The handlers are told to hold back at once
  (`queueFirstPorts`), a worker for the session starts one check each
  interval, in the order the addresses were asked about (`runFirstPorts`),
  and an address that shows a host is no longer held back and gets the
  second look described next (`sweepCheck.run`, `lookWhenFinished`). The
  worker and each check under way count as the session's background work.
  With a pace of 0 the first handler that asks tries the ports itself while
  the others wait, as before the pace.
- **A name that arrives late.** The engine works on an address once in a
  run. When the DNS plugin stores a forward name for an address
  (`dnsIP.process`), `support.LookAgainAtSwept` gives a swept address a
  second look: it is put back in the backlog, once, unless this engine
  knows that none of its probe handlers held back. At the second look the
  handlers find it named and probe every port; those that had run in full
  find it done within their TTL.
- **A name that arrives during the address's own work.** The three handlers
  run at once in the probe phase (`engine/registry/phases.go`), after the
  resolve phase has finished the reverse DNS lookup. Two things keep a name
  stored in that window from being lost. A handler that asks after the
  verdict was reached is told to hold back only if the address still has no
  DNS name: the first ports are tried once, the name is asked for every
  time. And an address still queued or under way cannot be queued again, so
  its second look waits: `watchLooks` asks the backlog every five seconds,
  about all the waiting addresses at once (`et.Backlog.Finished`), and
  queues each one when its own work is finished. The watcher counts as the
  session's background work, so the session is not reported finished
  between an address's work and its second look.

## The sweep budget: new addresses only, and requests that wait

A sweep in a netblock the scope holds spends that netblock's budget: 64
addresses to start with, and 64 more for each swept address found to host
something (`sweep_budget.go`). Two things about it changed together
(`engine/plugins/support/sweep_requests.go`).

**The budget pays for new addresses only.** The sweeps around neighboring
hosts overlap, and a sweep was charged for its size whether or not its
addresses had been swept before, so a refund of 64 often bought a handful
of new addresses. Now each address costs one the first time a sweep of the
netblock reaches it (`SweepBudget.claim`), and an address an earlier sweep
reached, or one removed as dead, is passed over at no cost. A sweep walks
outward from its host (`nearestFirst`), so the nearest addresses are the
ones swept when the budget runs out.

**A request the budget does not cover waits.** A sweep asked for while the
budget was empty used to be dropped, and the host's neighborhood was never
swept, however many refunds came later. The refunds come only as the
addresses of earlier sweeps are looked into, and the requests come as fast
as addresses are handled, so the less time an address takes, the more
requests met an empty budget: the first run with `sweep_probes: likely`
found fewer hosts than the run before it, with fewer sweeps made. Now what
the budget does not cover waits (`SweepBudget.request`): once for a
neighborhood (a second request around the same address only widens the one
waiting), at most 1,024 requests for a netblock. The budget's watcher
(`SweepBudget.watch`) counts the hits and gives the waiting requests their
turns every five seconds (`serveWaiting`): each sweeps up to 64 new
addresses, one refund's worth, and goes behind the others until its
neighborhood is covered, so every host has its nearest neighbors swept
before any has all of them. A request made while others wait goes behind
them. When the session's other work is done the watcher counts the hits
once more, whenever they were last counted, and removes the dead addresses
only when nothing is left to sweep.

**The host a request is around costs nothing and is judged.** The host is
stored already and nothing is looked up for it, yet it was the first
address its request paid for, and it was judged for a refund only once
paid for. With the budget empty, the requests around real hosts therefore
waited on a refund that only their own hosts could earn, and the sweeps
stopped with requests still waiting. Now the host is recorded when the
request is made, at no cost (`nbBudget.locate`), and judged as a swept
address is: one with a forward DNS name or a service refunds 64 at the
next count of the hits, which gives the oldest waiting request its turn,
and one with only its reverse DNS name earns nothing (nor does where a
geolocation source places an address: `saysNoHost` is the one rule for the
budget's hits and the removal of the dead addresses). So in a network that
answers reverse DNS for every address, the requests around addresses that
are nothing still wait, which is the budget doing its work. A host an
earlier sweep found dead is judged again when a request is made around it,
and a host earns its refund once. A sweep never passes the host itself to
its callback.

## Why the first ports are paced

A dead address takes its first-port check two seconds (the probe timeout),
so a session that checked each address as it was handled went through
several new addresses a second, in the first minutes of the run, when its
probes of the hosts that are there go out too. Runs with `likely` then
found fewer services than runs with `all`: single connections to hosts that
were up got no answer, a different set each run, for names and addresses
alike. A run with `named`, which sends no first-port connections, lost
none of them, and so did `all`, which sends many more connections in all
but stays long on each address (every port, paced), reaching a new address
less than once a second. Leaving port 22 out of the first ports changed
nothing, and no name lookup timed out. So what costs the connections is how
fast new addresses that nothing answers at are reached, whoever drops them:
the target's edge, the path, or the address translation in front of the
engine.

The checks therefore wait their turn: one address each
`options.sweep_first_pace_ms`. At 1,000, the rate `all` runs at, a run
found what `all` and `named` find, and its checks of about 2,500 swept
addresses took 45 minutes. At 500 they took 30 minutes, the services found
by name were the same, and a few services at addresses with no name were
not found: first-port connections to two such hosts got no answer. The
default is 500 (`config.DefaultSweepFirstPaceMS`), chosen for the shorter
run; 1,000 is the setting seen to lose nothing. One run at each pace, so
the difference between them is likely, not shown.

Two things follow from an address being held back before its check is made:

- The sweep budget does not judge it yet. `sweepWorkOf` is the session's
  work as the budget asks about it: the backlog, in which the work of an
  address whose check waits or is under way is not finished. So `recheck`
  does not find it dead, `pruneDead` does not remove it, and one that then
  shows a host still earns its netblock the refund.
- The budget's watcher does not take the session for drained while checks
  wait (`firstPortsWaiting`), so the dead addresses are removed only after
  the last check.

`addresses_held` now counts every swept address with no DNS name, since
each is held back until its check; those that showed a host are probed at
their second look.

## What the log shows

When the sweeps are over, `neighborhood sweeps` gives, for each netblock:
`requests`, `covered_at_once`, `waited`, `covered_after_waiting`,
`left_waiting` (no budget to the end), `dropped` (too many waiting, or the
netblock swept to its limit of 4,096 addresses), `addresses` (swept and
paid for), `already_swept` (passed over at no cost), `refunds`, and the
hosts the requests were around: `hosts_confirmed` (those with a forward DNS
name or a service) and `hosts_unconfirmed` (those with nothing but a
reverse DNS name). Many requests left waiting beside few confirmed hosts is
the budget stopping in dead space; requests left waiting beside many
confirmed hosts would be a fault.

The session's `shared network use: probes` lines count the first-port
connections under the handler that asked first, usually
`service_discovery/http_probes.(*ipaddrEndpoint).check`, and give
`addresses_held` for each handler that held probes back (`ProbeUsage.Held`).
The SSH summary counts them as `held`.
