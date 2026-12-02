# What the engine logs

A session's log goes to its subscribers (the client's stream) and to the
engine's log. Credentials a URL carries are taken out on the way
([SECRETS.md](SECRETS.md), "Keys in logs").

## Database writes that fail

A plugin often goes on without what it failed to store, so a failed write
must leave a trace on its own. `support.WriteFailed(sess, write, err)` does
that:

- the session counts the failure by kind (`et.SessionStats.NoteWriteFailure`);
- the first failure of each kind is logged as a warning, `database write
  failed`, with `write` (what was being written), `kind`, `caller` (the
  plugin function that made the write) and `error`;
- when the session ends, `database writes failed` gives each kind's count,
  in the session's log and in the engine's. A session whose writes all
  succeeded logs neither.

A kind is what was written plus the error with its values taken out: a
timeout is `timed out`, and any other error is its text up to the first
quoted value, with each number written as `N`. Errors that differ only in
the key or the size they mention are one kind, so a failure that repeats
ten thousand times is one warning and one count. A session tells at most 64
kinds apart. A write cut off because the session ended is not counted.

The shared helpers report their own failures: `LinkAsset`, `Relate` and
`Link`, `AddSource`, `AddProperty`, `AddEdgeProperty`, `StoreFingerprint`.
A plugin that writes through the repository directly calls `WriteFailed`
with the error instead of discarding it; a simple property is better
written with `support.AddProperty`.

## Writes to assets the session removed

The session stores a swept address before it looks into it, and removes
the ones nothing answered for ten minutes later (`support.pruneDead`). A
slower lookup of such an address, a reverse DNS query or a routing lookup
waiting on a rate limit, may still be on its way, and its write then
reaches an asset that is no longer stored. That is not a failure of the
database, and it is not logged as one: `support` remembers what the session
removed (`entityRemoved`), counts such a write by the plugin function that
made it (`et.SessionStats.NoteLateWrite`), and the session's last log lines
give the counts as `writes to assets the session had removed`.

The counts are also the measure of a real question: an address removed
before its reverse DNS lookup ran loses a name that lookup might have
found. A large count from the reverse DNS plugin says the lookups are
running later than the pruning.
