# Engine API access

The engine's API (`engine/api/server`, port 4000) creates and ends sessions
and adds assets to them, so whoever can call it can make the engine collect
from its address. `engine/api/server/access.go` decides which requests the
API answers; it is a mux middleware, added after the body limit.

## Rules

| Engine has | Request | Answer |
|:--|:--|:--|
| anything | `GET /api/v1/health` | answered |
| no credentials | remote address is not loopback | 403 |
| no credentials | loopback, but `Host` is not a local name | 403 |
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

The API speaks plain HTTP, so the credentials are only as private as the
network between the client and the engine.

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
same pair through one YAML anchor; the password defaults to the stack's
`AMASS_PASSWORD`. The engine's port is exposed to the stack's network only.

## Tests

`engine/api/server/server_test.go` (`TestAccessWithoutCredentials`,
`TestAccessWithCredentials`), `engine/api/client/v1/client_test.go`
(`TestClientCredentials`) and `config/engineapi_test.go`
(`TestLoadEngineEnvSettings_Credentials`).
