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
