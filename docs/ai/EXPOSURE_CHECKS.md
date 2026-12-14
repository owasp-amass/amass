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

## NTLM names

The same option turns on `engine/plugins/service_discovery/ntlm_probes`.
For a Service of type `rdp`, `smb`, `mssql`, `smtp`, `imap` or `pop3`, or a
`web-service` whose stored `WWW-Authenticate` offers NTLM or Negotiate, it
starts an NTLM login with no name and no password and reads the CHALLENGE
(MS-NLMP 2.2.1.2) the server answers with:

- **SMTP, IMAP, POP3:** `AUTH NTLM` (RFC 4954, RFC 9051, RFC 5034), after
  STARTTLS or STLS when NTLM is offered only behind it; the login is then
  cancelled with `*` and the session ended.
- **HTTP:** one GET with `Authorization: NTLM` (or `Negotiate`) carrying the
  NEGOTIATE message (RFC 4559).
- **RDP:** the X.224 request asks for CredSSP; when the server selects it,
  the TLS handshake is completed and the first TSRequest (MS-CSSP) sent.
- **SMB:** an SMB2 NEGOTIATE, then a SESSION_SETUP carrying the NEGOTIATE in
  SPNEGO; the answer's security buffer carries the CHALLENGE.
- **MS-SQL:** a PRELOGIN, then a LOGIN7 asking for integrated security with
  the NEGOTIATE as its SSPI data and no user name or password. Unless the
  server does not support encryption, the TLS handshake travels inside TDS
  PRELOGIN packets and the LOGIN7 inside TLS (MS-TDS 2.2.6.5); the answer
  comes in the clear when only the login is encrypted, inside TLS otherwise,
  and its SSPI token carries the CHALLENGE.

The challenge's target information gives the server's NetBIOS and DNS
names and, with its version, the OS build. The DNS names are stored as FQDNs
the Service names: the host's as `hostname`, the domain and forest as
`domain` (open-asset-model `serviceRels`). In-scope names are
dispatched. The NetBIOS names and the version are logged.
