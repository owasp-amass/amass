# Exports

`amass export <kind>` writes what was found as records other systems read.
User documentation is in the docs repository (`usage/export.md`).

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
- `internal/ai/mcp/export_tool.go` is the assistants' tool,
  `export_findings`: the same records, most severe first and bounded,
  returned to the assistant. It is read-only and has no sender.

A new kind of export is an entry in `exportOps`, its help in `commandHelp`,
a case in `run`, and its record or format in `internal/export`. A new
system to send to is a name in `Destinations`, its settings in
`settingNames`, its secret's field in `CredentialField` and a case in
`Sender.Send`.
