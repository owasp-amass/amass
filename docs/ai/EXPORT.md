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

A new kind of export is an entry in `exportOps`, its help in `commandHelp`,
a case in `run`, and its record or format in `internal/export`.
