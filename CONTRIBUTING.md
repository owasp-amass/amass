# Contributing

Thank you for helping the OWASP Amass Project! The
[open issues](https://github.com/owasp-amass/amass/issues) show what needs
work, and the [Discord server](https://discord.gg/ANTyEDUXt5) is the place to
ask before you start on something large. Everyone who takes part follows the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Making a change

1. Fork the repository on GitHub, clone your fork, and add this repository
   to it: `git remote add upstream https://github.com/owasp-amass/amass`
2. Make a branch from the latest `develop`:
   `git fetch upstream` and `git switch -c my-change upstream/develop`
3. Make the change, with a test that fails without it.
4. Check it:

   ```bash
   gofmt -l .
   go vet ./...
   go test ./...
   golangci-lint run ./...
   ```

5. Rebase on `upstream/develop`, push the branch to your fork, and open a pull
   request against `develop`. Pull requests against `main` are not merged.

## Test data

Tests must never name the assets of a real organization, including the
ones seen while testing against live targets: no domains, networks,
autonomous systems, addresses, phone numbers, identifiers or people taken
from a real enumeration. When a test needs a realistic subject, use
OWASP's (`owasp.org`, OWASP Foundation), Utica University's (`utica.edu`)
or SUNY Poly's (`sunyit.edu`). Name every other party with reserved or
made-up names (`example.com`, `*.example`, `acme.example`), and use the
documentation address ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`, `2001:db8::/32`) and autonomous system numbers
(64496–64511). The engine treats `192.0.2.0/24` as reserved, so an
organization's own network in a test is `198.51.100.0/24` or
`203.0.113.0/24`.

`internal/testpolicy` checks the domains named in test data. A provider,
registry or made-up name it rejects goes in
`internal/testpolicy/testdata/allowed_domains.txt`; a real organization's
domain is replaced.

## Workflows

What builds, tests and releases Amass is in `.github/workflows`, and
`internal/buildchain` holds the rules those files keep. `go test ./...`
reads them, so a change that breaks a rule fails like any other test:

- An action is named by the commit of a release, with the release beside
  it: `uses: actions/checkout@<40 digits> # v7.0.1`. A tag such as `@v7`
  can be moved by whoever holds the action's repository; a commit cannot.
- A tool a step installs is a named release, never `latest`.
- Nothing is downloaded and handed to a shell.
- A workflow says what its token may do, and one a pull request starts
  may only read.
- A checkout sets `persist-credentials: false`, unless a later step pushes
  with the token.

Dependabot proposes newer releases of the actions, the Go modules and the
Dockerfile's images each week, against `develop`
(`.github/dependabot.yml`). It does not raise the tools the workflows
name by release, which are raised by hand: GoReleaser (`go.yml` and
`goreleaser.yml`), golangci-lint (`lint.yml`) and govulncheck
(`build-chain.yml`).

The `build-chain` workflow scans every push for known vulnerabilities in
the Go release and the modules Amass calls. To run the scan yourself:

```bash
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

The same rules are kept by the workflows of the documentation, Compose,
asset-db, open-asset-model and resolve repositories. To read a clone of
one against them, name it in `AMASS_BUILD_DIRS`:

```bash
AMASS_BUILD_DIRS=../asset-db go test ./internal/buildchain
```

## Fuzz tests

A function that reads what a server, a document or a file sent (a
parser of bytes or of text Amass did not write) has a fuzz test beside
it, in the package's `fuzz_test.go`. The test says what the rest of Amass
relies on, whatever the input: the function returns, what it keeps is
text, and nothing is larger than its bound. Its seeds run with every
other test. To search on for new inputs:

```bash
go test -run '^$' -fuzz '^FuzzReadEXIF$' -fuzztime 60s ./internal/docmeta
```

The `fuzz` workflow does that for every fuzz test once a week, and runs
the seeds as a 32-bit build, where a bound check that adds an offset to a
length can wrap:

```bash
GOARCH=386 go test -run '^Fuzz' ./...
```

When a search finds a failing input, fix the function and add the input
to the test's seeds (`f.Add`), so the test keeps it from coming back.

The `tests` workflow also runs every test as a 32-bit build, in its
`Test as 386` job. To do the same on your machine:

```bash
GOARCH=386 CGO_ENABLED=0 go test ./...
```

## Goroutines

Every `go` statement says what a panic in it does, and
`internal/testpolicy` holds each one to it:

- Work on one item (a request, an answer, a document) is a function that
  first defers `et.Guard` (`support.Guard` in a plugin). Its panic fails
  that item and is logged with its stack, as a handler's is.
- A loop the engine cannot run without has a comment above it that begins
  `unguarded:` and gives the reason. Its panic stops the engine, where it
  is seen: stopped quietly, the loop would leave an engine that runs and
  does nothing.

## File length

A Go file written by hand has at most 500 lines, tests included, and
`internal/testpolicy` holds each one to it. A file that grows past that is
split by subject: move whole declarations, unchanged, to a new file of the
same package named for what they are about. Generated files are exempt.
