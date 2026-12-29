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
    generic handle, and no part the organization's own name, the registered
    domain's first label). Offices, departments and groups have mailboxes too
    (`admissions`, `wellnesscenter`, `cs-dept`, `acme_events`), and live runs
    showed their handles find only strangers;
  - the username of a `directory` Account (from document metadata) whose realm is
    in the footprint (`directory`), on the same evidence as a mailbox: a Person
    the account names as its `user`, or a username that reads as a name.
    Documents also name workstations and shared logins (`lab-pc-a524`). The Account takes the standing of the File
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

**Verified or a lead (`support.ProvedTie`, shared with the code-host
plugins).** A profile is verified when somebody other than its writer
vouches for it. Whoever holds a handle writes the profile, so what it says
of itself is one party's word: it makes a lead worth a look and verifies
nothing. The proved ties, each with its confidence:

| Proved tie | Confidence |
| --- | --- |
| The platform proved the registered domain as the handle (Bluesky) | 95 |
| The platform verified the footprint domain the profile names (GitHub's verified badge) | 95 |
| A stored page of a host in scope links to the profile (`support.ProfileLinkedFromScope`) | 92 |

What the profile says of itself (`support.ProfileTie`) is kept on a lead as
`tied_by` and `tied_confidence`, tried in this order:

| What the profile names | Confidence |
| --- | --- |
| A URL on a footprint domain | 90 |
| An email address at a footprint domain | 90 |
| A bare footprint host name | 85 |
| An in-scope phone number in what the profile says of itself | 85 |
| An in-scope organization's exact name (its `company` or display name) | 80 |

The phone and the name are judged by the session's scope (`IsAssetInScope`).
A near-match name doesn't tie, because unrelated organizations share names.
A person links a lead in review (`amass review approve`). A code-host
organization that is a lead is stored with its profile page only: its
repositories, members and websites aren't read, and it gets no
`namespace_domain`, so the related lens takes nothing from it.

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
- `profile_page` points to the profile URL, and `shares_username` to the seed
  asset.
- The property `verified` is `true` or `false`, `verified_by` says who
  vouched for a verified profile, `tied_by` what a lead says of itself,
  `seed_kind` is `organization` or `person`, and `profile_summary` (`summary.go`)
  is what the profile says (name, organization, location, website, bio and links
  off the platform, from `profile_fields` or a page's `og:` tags, at most
  `max_profile_summary` characters), so a lead can be judged later without
  asking again.
- The accounts lens (`internal/lens/accounts_stored.go`) lists these with the
  accounts it derives from profile URLs. It shows leads apart, keeps them out of
  the platform counts. Run as `amass lens accounts`, it proposes the
  organization's leads for review, with the model's judgment as advice
  (`docs/LENSES.md`); verified accounts and people's leads aren't proposed.
- The source's confidence is 80 for a verified profile and 30 for a lead.
- A verified profile is linked from its owner with `account`:
  - organization seeds: the organization that controls the domain;
  - email seeds: the Person whose `id` the address is;
  - directory seeds: the Person the account names as its `user`.
- Its footprint website is linked and dispatched.
- Up to 20 other platforms' profiles that a verified profile links
  (`semantics.AccountHandle` on the URLs in its answer) are stored as verified
  accounts. Their `shares_username` points to the profile that links them. They are
  not asked about further. An unverified profile's links are ignored.
- Up to 20 of its links to other sites (`siteLinks`: off-platform, not a
  platform profile, not the footprint website) are stored as its `website`
  URLs, without being enumerated. The related lens reads them for the
  `profile-website` signal once the profile is linked to the organization.
  The signal speaks as the organization (`subject`): the links are read
  only from a profile that is verified and linked to the organization, so
  what it lists as its sites is the organization's own word. It seconds the
  domain's own evidence about a domain, or a public source's; alone it adds
  nothing, being supporting evidence.

**Judging leads (`relevance.go`).** A lead is handed to the session's judge
(`et.AccountRelevanceDecider`; `ai.AccountRelevanceModel` when a main model is
configured and attribution isn't `off`, set in `setupMainModel`):
- **Rule gate (`inCommon`):** the lead is asked about only when what it says of
  itself (`support.ProfileParts`, and its off-platform links' hosts) shares a
  word of four letters or more with the scope's anchors: the subject's name,
  the organization's own addresses (`legal_address`, `hq_address`,
  `location`) and up to five footprint domains. The handle itself and
  `commonWords` don't count. Otherwise it gets `relevance: unrelated` and
  `relevance_by: rule: nothing in common with the scope`, and isn't asked.
- **Budget:** at most `max_relevance_questions` leads a session
  (`account_platforms.json`), shared by every platform's plugin, asked one at a
  time on the `account relevance` background lane. The model shares the
  session's `ModelBreaker`.
- **The question:** how the handle was taken, what the profile says of itself,
  its off-platform links and the anchors, numbered. An answer of `relevant` or
  `unrelated` must cite at least one fact, or it is refused.
- **Deciding (`decisions.go`):** the judge reads what the profile says of
  itself, so `relevant` is advice at any confidence and links nothing. An
  `unrelated` for an organization's handle, under attribution `auto`, at or
  above the attribution bar (`support.AttributionBar` for the plugin),
  rejects the lead: it is journaled as the lead's account proposal
  (`review.LeadProposal`) with a rejection by `review.DeciderReviewer(by)`,
  which a person can approve or retract (`amass review retract` puts it back
  to pending under their name). A lead a person decided or holds for review
  isn't decided again. Every other answer, and every answer on a person's
  handle, is advice.
- **Recorded:** `relevance`, `relevance_by`, `relevance_confidence`,
  `relevance_reason` and `relevance_cites` (the cited facts) on the account.
  The accounts lens shows the judgment on each lead it leaves a lead.
- An organization's leads become review proposals through `amass lens
  accounts` (`docs/LENSES.md`), with this judgment as their advice. The
  `account_relevance` classifier kind (`internal/ai/account_relevance_adjudicator.go`)
  learns from people's decisions on them (approved is positive, rejected or
  retracted negative) and from the main model's judgments of 90 or more on
  leads no person decided (waiting, or linked or rejected by the model). Its features (`ai.AccountRelevanceFeatures`) are stored
  on the account as `relevance_features` when the lead is asked about, and
  carried by the proposal: the platform, the seed's kind, the profile parts
  given, the off-platform links and which anchor kinds (name, address,
  domain) share a word. `ai.AccountRelevanceDecider` asks a trained classifier
  first, as advice unless `classifier_applies`, and the main model when the
  classifier is unsure or may only advise.

**Adding a platform.** Add an entry or a `check` block to
`account_platforms.json`, citing the platform's documentation for the address
asked. A platform that can't be asked without signing in gets no check; the
accounts lens still recognizes its profile URLs.
