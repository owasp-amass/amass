<p align="center">
  <a href="https://owasp.org/www-project-amass/">
    <img src="https://raw.githubusercontent.com/owasp-amass/docs/master/images/amass_banner.png" alt="OWASP Amass: attack surface mapping and asset discovery" width="720">
  </a>
</p>

<p align="center">
  <a href="https://owasp.org/projects/#sec-flagships"><img src="https://img.shields.io/badge/owasp-flagship%20project-48A646.svg" alt="OWASP Flagship Project"></a>
  <a href="https://github.com/owasp-amass/amass/releases/latest"><img src="https://img.shields.io/github/release/owasp-amass/amass" alt="Latest release"></a>
  <a href="https://github.com/owasp-amass/amass/actions/workflows/go.yml"><img src="https://github.com/owasp-amass/amass/actions/workflows/go.yml/badge.svg" alt="Tests"></a>
  <a href="https://hub.docker.com/r/owaspamass/amass"><img src="https://img.shields.io/docker/pulls/owaspamass/amass.svg" alt="Docker pulls"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue" alt="Apache 2.0 license"></a>
  <a href="https://discord.gg/ANTyEDUXt5"><img src="https://img.shields.io/discord/433729817918308352.svg?logo=discord&label=Discord" alt="Discord"></a>
</p>

**OWASP Amass finds what an organization exposes to the internet, who is behind
it, and what needs attention first.** Give it a domain. It collects from public
data sources, DNS and, when you allow it, the hosts themselves, and stores what
it finds as a graph you can read, question, review and export.

[Documentation](https://owasp-amass.github.io/docs/) ·
[Your first enumeration](https://owasp-amass.github.io/docs/guides/first-enumeration/) ·
[Discord](https://discord.gg/ANTyEDUXt5)

## Quick start

```bash
go install github.com/owasp-amass/amass/v6/cmd/amass@latest

amass enum -d example.com          # collect
amass lens report -d example.com   # read the results
```

With no configuration, Amass keeps its findings in a SQLite file on your
computer. Collection is passive unless you add `-active`, which contacts the
target's hosts: use it only on assets you own or may test.

## What it does

```mermaid
flowchart LR
  T["Domains · IPs · ASNs"] --> E["<b>enum</b><br/>collect"]
  E --> DB[("Asset Database")]
  DB --> L["<b>lens</b><br/>read"]
  DB --> V["<b>viz</b><br/>explore"]
  DB --> A["<b>ai</b><br/>ask"]
  DB --> R["<b>review</b><br/>decide"]
  DB --> X["<b>export</b><br/>hand on"]
```

- **Collects widely.** Names, addresses and networks, and also certificates,
  services and their software, documents, cloud storage, registrations,
  subsidiaries, funding and vendors.
- **Answers questions.** `amass lens` has a view for each: what is exposed, which
  software has known vulnerabilities, what could be taken over, who the vendors
  are, what changed, and how an attacker could use it.
- **Shows its evidence.** Findings keep the sources they came from, and how much
  each source is trusted.
- **Keeps you in charge.** Amass records what strong evidence supports and
  proposes the rest for your review. You can undo anything it decided, or have it
  decide nothing.
- **Works with AI assistants.** An MCP server lets Claude, Cursor, VS Code and
  others query the graph. Language models are optional: collection, the lenses
  and the exports need none.
- **Fits your tools.** It exports to SARIF, STIX, MISP, BloodHound, Burp, ZAP,
  ticket systems, target lists and more.

<p align="center">
  <img src="https://raw.githubusercontent.com/owasp-amass/docs/master/docs/assets/explorer.jpg" alt="The graph explorer in 3D: owasp.org in the middle, its host names around it, and the networks that host them, colored by provider" width="800">
</p>

## Commands

| Command | What it does |
| --- | --- |
| `amass enum` | Collects what a target exposes |
| `amass lens` | Shows one view of the results, or a full report |
| `amass viz` | Gives a link that opens the graph explorer in your browser (needs the MCP server) |
| `amass ai` | Answers questions in plain language, and serves the MCP tools |
| `amass review` | Lists what Amass proposes, for you to approve or reject |
| `amass export` | Writes findings for other tools |
| `amass reconcile` | Compares the results with an inventory or a cloud account |
| `amass secrets` | Stores data source keys, encrypted |

Run `amass <command> -h` for the flags, and `amass completion install` for Tab
completion. The
[documentation](https://owasp-amass.github.io/docs/usage/) covers every command.

## Install

| How | Command |
| --- | --- |
| Go | `go install github.com/owasp-amass/amass/v6/cmd/amass@latest` |
| Homebrew | `brew tap owasp-amass/homebrew-amass` then `brew install amass` |
| Docker | `docker pull owaspamass/amass:latest` |
| Binaries | [The latest release](https://github.com/owasp-amass/amass/releases/latest) |
| The whole framework | [amass-docker-compose](https://github.com/owasp-amass/amass-docker-compose) |

Docker Compose sets up Amass with PostgreSQL and, if you choose, the MCP server
with its graph explorer and the AI features. It suits repeated runs and
several engines on one database.

## The Amass family

- [Open Asset Model](https://github.com/owasp-amass/open-asset-model): the types
  and relationships everything is described with
- [Asset Database](https://github.com/owasp-amass/asset-db): the library that
  stores them in PostgreSQL, SQLite or Neo4j
- [amass-docker-compose](https://github.com/owasp-amass/amass-docker-compose):
  the full framework in containers
- [docs](https://github.com/owasp-amass/docs): the documentation site

## Getting help and contributing

Ask questions on [Discord](https://discord.gg/ANTyEDUXt5), where the community
can help. Please keep GitHub [issues](https://github.com/owasp-amass/amass/issues)
for bugs and feature requests. New contributors are welcome: start with the
[contributing guide](CONTRIBUTING.md).

## Corporate supporters

[![WhoisXML API](https://raw.githubusercontent.com/owasp-amass/docs/master/images/supporters/whoisxmlapi_logo.png)](https://www.whoisxmlapi.com/)

## License

[Apache License 2.0](LICENSE). OWASP Amass and any contributions are Copyright ©
Jeff Foley 2017-2026. Some subcomponents have separate licenses.
