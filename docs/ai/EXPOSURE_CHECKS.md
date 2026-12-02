# Exposure checks

The `Exposure-Checks` plugin (`engine/plugins/webfiles/exposure_checks.go`)
runs only when `options.exposure_checks` is true (`config.ExposureChecks`)
and the session is active. It uses the web-file trigger and request helpers
(`support.WebHostToCheck`, `support.ProbeBody`): the default HTTPS origin of
each live web host in scope, one GET per catalog path, paced like the other
probes, nothing fetched past that answer. A redirect is followed only to a
host in scope ([REDIRECTS.md](REDIRECTS.md)), and a file found that way is
reported on the host that was asked; a redirect that leaves the scope is no
finding.

- **Catalog (`internal/semantics/exposure_checks.json`,
  `semantics.ExposureChecksCatalog`):** each check has a kind, a title, a
  path, a pattern and a source (the documentation of the file or page). A
  200 answer counts only when its body matches the pattern
  (`ExposureCheck.Matches`), so a site that answers every path with its home
  page is not reported. Bodies over `max_bytes` are skipped.
- **Storage:** the URL, joined to its host (`support.StoreHostFile`), with
  the simple property `exposure` (`semantics.ExposureProperty`) naming the
  kind. The body goes through the secret scanner (`leaks.Recorder`): a
  credential is stored as an `exposed_secret` Identifier (kind and hash), its
  value sealed in the secrets store.
- **Lens (`internal/lens/exposure_files.go`):** `exposedFiles` finds the
  URLs of each kind with one value search (`FindByTagValue`) and notes those
  in the footprint or joined to one of its hosts (`onFootprintHost`), under
  the exposure class `exposed_files`, listed after leaked credentials.
