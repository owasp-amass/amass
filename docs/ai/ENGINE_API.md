# Engine API access

The engine's API (`engine/api/server`, port 4000) creates and ends sessions
and adds assets to them, so whoever can call it can make the engine collect
from its address. `engine/api/server/access.go` decides which requests the
API answers; it is a mux middleware, added after the body limit. It also
gives the address the engine listens on (`access.address`): `127.0.0.1:4000`
when it answers its own host only, so that another host doesn't find the port
open, and every address when it answers others. The rules below hold
whichever it is.

## Rules

| Engine has | Request | Answer |
|:--|:--|:--|
| anything | `GET /api/v1/health` | answered |
| no credentials | remote address is not loopback | 403 |
| no credentials | loopback, but `Host` is not a local name | 403 |
| credentials, no certificate, plain HTTP not allowed | remote address is not loopback | 403 |
| credentials | no or wrong HTTP Basic credentials | 401 |
| anything | `Origin` present and not the request's `Host` | 403 |
| anything | a body whose `Content-Type` is not `application/json` | 415 |

- **Credentials** are `AMASS_ENGINE_USER` and `AMASS_ENGINE_PASSWORD`
  (`config.EngineCredentials`); both must be set. They are read once, when
  the server is made, and compared as SHA-256 digests in constant time.
- **Local names** are `localhost`, any loopback address, the host's own name
  and `AMASS_ENGINE_HOST`. The check stops a page in a local browser from
  reaching the engine through a name that someone points at loopback.
- **Origin and Content-Type** stop the requests a web page can send another
  origin without asking. The WebSocket upgrader keeps its default origin
  check for the same reason. The engine's clients are programs and send no
  `Origin`.
- Requests that match no route are answered 404 or 405 before the middleware
  runs; they reveal nothing.
- The start-up log line `Server listening on` carries `answers`, which says
  which mode the engine is in.

## Encryption

The credentials are a password in every request, so between hosts they
cross an encrypted connection or none (`config/engineapi.go`):

- **HTTPS.** With `AMASS_ENGINE_TLS_CERT` and `AMASS_ENGINE_TLS_KEY`
  (`config.EngineTLSFiles`; one without the other keeps the engine from
  starting) `Server.serve` answers over TLS 1.3 only. Every client is one
  of the engine's own, so nothing older is needed, and the key exchange Go
  negotiates at 1.3 resists a recording decrypted later.
- **No certificate.** The engine answers its own host only, as it does
  without credentials: a request from another address is refused before its
  credentials are looked at. By then the password has crossed the network,
  so the client refuses first: `client.NewClient` returns an error for a
  plain `http` URL of a host that is not loopback (`config.LoopbackHost`)
  when it has credentials to send.
- **A private network.** `AMASS_ENGINE_ALLOW_HTTP=true`
  (`config.EnginePlainHTTPAllowed`) lifts both refusals. The compose stack
  sets it for its own network.
- **Verification.** A client verifies the engine's certificate against the
  system's authorities and those in the PEM file `AMASS_ENGINE_TLS_CA`
  (`Client.trust`), for its requests and for the log stream's WebSocket.
- **Readiness.** `client.Ready` (the `ae_isready` command, and `amass` deciding
  whether an engine is running on this host) asks only the health route,
  over the scheme `config.EngineScheme` gives. It sends no credentials and
  reads only the status, so it does not verify the certificate, which
  seldom names the address a probe on the engine's host uses.
  `Client.HealthCheck` sends no credentials either.
- **Defaults.** Where the environment gives the engine a certificate, or
  `AMASS_ENGINE_SCHEME` is `https`, the default engine URL is
  `https://127.0.0.1:4000` (`config.DefaultEngineURL`) and
  `LoadEngineEnvSettings` builds an `https` URL. Set `AMASS_ENGINE_HOST` to
  the name the certificate was issued for.

## Clients

`client.NewClient` (`engine/api/client/v1`) takes the credentials from the
engine URL's user information and removes them from the URL it keeps; with
none in the URL it uses `config.EngineCredentials`. They are sent as a
header on every request and on the WebSocket dial, and `Client.Address`
gives the URL without them for messages. Every command that talks to the
engine goes through this client, so none needs its own handling.

`config.LoadEngineEnvSettings` builds the engine URL from the environment
with the credentials escaped.

## Compose

The compose repository gives the engine and each service that calls it the
same pair through one YAML anchor, with `AMASS_ENGINE_ALLOW_HTTP`, since
the API crosses only the stack's private network. The engine's port is
exposed to that network only.

## Tests

`engine/api/server/server_test.go` (`TestAccessWithoutCredentials`,
`TestAccessWithCredentials`, `TestPlainHTTPFromAnotherHost`),
`engine/api/server/tls_test.go` (`TestEngineServesHTTPS`),
`engine/api/client/v1/client_test.go` (`TestClientCredentials`,
`TestClientRefusesPlainHTTPToAnotherHost`,
`TestClientVerifiesTheEnginesCertificate`,
`TestReadinessSendsNoCredentials`) and `config/engineapi_test.go`
(`TestLoadEngineEnvSettings_Credentials`, `TestEngineTLSFiles`,
`TestEnginePlainHTTP`).
