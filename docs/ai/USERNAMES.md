# Platform usernames

The username checks (`engine/plugins/usernames`) ask public platforms, without
signing in, whether handles taken from the footprint have profiles there. Each
platform with a `check` block in `internal/semantics/account_platforms.json`
(`semantics.CheckedPlatforms`, `account_checks.go`) is its own plugin, named by
the check's `plugin` field:

| Plugin | Platform |
| --- | --- |
| `GitHub-Users` | GitHub |
| `GitLab-Users` | GitLab |
| `Docker-Hub-Users` | Docker Hub |
| `Codeberg-Users` | Codeberg |
| `Keybase` | Keybase |
| `DEV-Community` | DEV |
| `Mastodon-Social` | Mastodon (mastodon.social) |
| `Bluesky` | Bluesky |
| `Telegram` | Telegram |
| `Linktree` | Linktree |

`usernames.Plugins()` builds one per platform for the engine's plugin list, so
each data source has its own transformations (`FQDN->Keybase`), TTL, pacing, log
lines and source name. They run in passive mode, because they contact the
platforms only and never the target's own hosts.

**Seeds (`seeds.go`).** Every seed comes from the footprint (`support.Footprint`,
`support.SessionFootprint`). Nothing outside the footprint is guessed.

- Organization handles, from each in-scope registered domain (`domain`, on FQDN
  events):
  - the handles the organization's stored `website` and `social_media_profile`
    URLs name (`semantics.AccountHandle`);
  - the domain's first label;
  - the domain itself, on platforms whose check sets `domain_handles`. Bluesky
    resolves a domain handle only after the domain's holder proves it, so such a
    hit is verified.
- People's handles:
  - the local part of an email Identifier whose domain is in the footprint
    (`email`), when the mailbox is a person's: a Person has it (`id`), or the
    local part reads as a name (`readsAsName`: `jane.smith`, `j_smith`, no part a
    generic handle). Offices and departments have mailboxes too
    (`admissions`, `wellnesscenter`), and a live run showed their handles find
    only strangers;
  - the username of a `directory` Account (from document metadata) whose realm is
    in the footprint (`directory`). The Account takes the standing of the File
    that `contains` it (`standing.json`), so `Account-><plugin>` runs under the
    footprint policy on the accounts of the target's own documents;
  - at most `max_person_seeds` of these per session.
- Never seeds:
  - handles in `generic_handles`, and role words (`semantics.RoleWord`,
    `name_kinds.json`);
  - handles a platform's `handle` expression rejects.

People's handles are bounded per session across all the plugins
(`personSeeds`): a seed one plugin took is asked by the others too.

A check's `seeds` can limit it to one kind. GitHub and GitLab are asked about
people's handles only, because the code-host plugins (`GitHub-Organizations`,
`GitLab-Groups`) read organizations there.
GitHub requests come out of the engine's shared hourly budget
(`support.GitHubRequestAllowed`).

**Asking (`check.go`).** Each plugin is paced engine-wide at its platform's
`requests_per_minute`, and asks about each handle once per session. `AccountCheck.Judge` reads the answer:
- the `status` that means found, confirmed by a non-empty `json` path or by the
  `contains` text;
- a `missing` status means no such profile;
- anything else (a rate limit, an outage, an answer that won't parse) is unknown
  and stores nothing.

Each plugin logs `platform account found` for every profile it stores (verified
or a lead), and `username check unknown` with `why` for an answer that was
neither: `budget` when no GitHub requests were left, `error` when there was no
answer, or the HTTP status. A check that stops working shows up as unknowns, or
as nothing ever found.

**Verified or a lead (`support.ProfileTie`, shared with the code-host
plugins).** A profile is verified when it ties to the
session's scope. The ties are tried in this order, each with its confidence:

| Tie | Confidence |
| --- | --- |
| The platform proved the registered domain as the handle (Bluesky) | 95 |
| A URL on a footprint domain (it becomes the account's `website`) | 90 |
| An email address at a footprint domain | 90 |
| A bare footprint host name | 85 |
| An in-scope phone number in what the profile says of itself | 85 |
| An in-scope organization's exact name (its `company` or display name) | 80 |

The phone and the name are judged by the session's scope (`IsAssetInScope`), so
an enumeration seeded by a phone number or an organization can verify profiles
too. A near-match name doesn't tie, because unrelated organizations share names;
it stays a lead for the model or a person. Two people can hold one handle, so
any other profile is a lead.

**Attribution follows policy (`support.AttributionBar`, shared with the
code-host and package plugins).** A verified profile is linked to its owner
only when its tie's confidence meets the confidence the configuration sets
(`config.SetConfidence`) for the platform plugin's transformation:
- `FQDN-><plugin>` for organization handles (`FQDN->Keybase`);
- `Identifier-><plugin>` for email local parts;
- `Account-><plugin>` for directory accounts;
- the type's `->ALL` transformation when none of these sets one.

A confidence that only `transformations.default` filled in (the default
configuration's 50) is not a bar: without one set, the bar is 80, or the
defaults' confidence when that is higher. The defaults can raise the bar, so
the strict policy's 101 attributes nothing, but never lower it.
`Transformation.InheritedConfidence` marks a filled-in confidence, and travels
with the configuration to the engine.

Above 100 (the strict policy), profiles are still stored and verified, but none is
attributed, and neither are the profiles they link. The tie's confidence is kept
as `verified_confidence`.

**Storage (`store.go`).**
- `Account{unique_id: <check id>:<handle>}`. Its account type is the check's
  `kind` (default `platform_profile`). GitHub and GitLab use `code_host_user`, or
  `code_host_organization` when GitHub says the handle is an organization, so they
  share IDs with the code-host plugins.
- `profile_page` points to the profile URL, and `username_seed` to the seed
  asset.
- The property `verified` is `true` or `false`, `verified_by` says what tied
  it, `seed_kind` is `organization` or `person`, and `profile_summary` (`summary.go`)
  is what the profile says (name, organization, location, website, bio and links
  off the platform, from `profile_fields` or a page's `og:` tags, at most
  `max_profile_summary` characters), so a lead can be judged later without
  asking again.
- The accounts lens (`internal/lens/accounts_stored.go`) lists these with the
  accounts it derives from profile URLs. It shows leads apart, keeps them out of
  the platform counts, and proposes neither leads nor stored accounts for review.
- The source's confidence is 80 for a verified profile and 30 for a lead.
- A verified profile is linked from its owner with `account`:
  - organization seeds: the organization that controls the domain;
  - email seeds: the Person whose `id` the address is;
  - directory seeds: the Person the account names as its `user`.
- Its footprint website is linked and dispatched.
- Up to 20 other platforms' profiles that a verified profile links
  (`semantics.AccountHandle` on the URLs in its answer) are stored as verified
  accounts. Their `username_seed` points to the profile that links them. They are
  not asked about further. An unverified profile's links are ignored.

**Adding a platform.** Add an entry or a `check` block to
`account_platforms.json`, citing the platform's documentation for the address
asked. A platform that can't be asked without signing in gets no check; the
accounts lens still recognizes its profile URLs.
