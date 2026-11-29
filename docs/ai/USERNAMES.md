# Platform usernames

The `Usernames` plugin (`engine/plugins/usernames`) asks public platforms, without
signing in, whether handles taken from the footprint have profiles there. The
platforms and their checks are the entries with a `check` block in
`internal/semantics/account_platforms.json` (`semantics.CheckedPlatforms`,
`account_checks.go`). It runs in passive mode, because it contacts the platforms
only and never the target's own hosts.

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
    in the footprint (`directory`);
  - at most `max_person_seeds` of these per session.
- Never seeds:
  - handles in `generic_handles`, and role words (`semantics.RoleWord`,
    `name_kinds.json`);
  - handles a platform's `handle` expression rejects.

A check's `seeds` can limit it to one kind. GitHub and GitLab are asked about
people's handles only, because the `Code-Hosts` plugin reads organizations there.
GitHub requests come out of the engine's shared hourly budget
(`support.GitHubRequestAllowed`).

**Asking (`check.go`).** Each seed is put to the platforms at once. Each platform
is paced engine-wide at its `requests_per_minute`, and each platform and handle is
asked once per session. `AccountCheck.Judge` reads the answer:
- the `status` that means found, confirmed by a non-empty `json` path or by the
  `contains` text;
- a `missing` status means no such profile;
- anything else (a rate limit, an outage, an answer that won't parse) is unknown
  and stores nothing.

The plugin logs `username checks` for each seed with its found, verified, missing
and unknown counts, and `unknown_why`: for each platform whose answer was
unknown, why (`budget` when no GitHub requests were left, `error` when there was
no answer, or the HTTP status). A check that stops working shows up there as unknowns, or as
nothing ever found.

**Verified or a lead (`ties`).** A profile is verified when its answer names the
footprint: first a URL whose host is in it, then an email address, then a bare
host name. The first footprint URL becomes the account's `website`. Two people can
hold one handle, so any other profile is a lead.

**Storage (`store.go`).**
- `Account{unique_id: <check id>:<handle>}`. Its account type is the check's
  `kind` (default `platform_profile`). GitHub and GitLab use `code_host_user`, or
  `code_host_organization` when GitHub says the handle is an organization, so they
  share IDs with the `Code-Hosts` plugin.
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
