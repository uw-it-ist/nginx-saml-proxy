# SAML Gateway adapter

This separate service implements Envoy's gRPC `envoy.service.auth.v3.Authorization`
API for kgateway 2.3.1. It calls the existing SAML proxy's JSON `/status` endpoint
with the session cookie. The SAML image, login/ACS routes, session signing key,
cookie format and group assertions remain owned by the existing proxy.

Build from the repository root with `docker build -f Dockerfile.gateway-auth .`.
Run tests with `cd gateway-auth && go test -race ./...`.

| Environment variable | Default / requirement |
| --- | --- |
| `ALLOWED_HOSTS` | Required comma-separated, explicit external DNS hostnames |
| `SAML_STATUS_URL` | `http://nginx-saml-proxy:5000`, a fixed private service origin |
| `SAML_TIMEOUT` | `2s`; kgateway's auth timeout must be longer (use `3s`) |
| `GRPC_ADDRESS` | `:9000` |
| `HEALTH_ADDRESS` | `:8081`; `/healthz` checks the adapter process |

The Service's gRPC port must declare `appProtocol: kubernetes.io/h2c`.
Keep this service private and restrict network access to the gateway. Configure
`GatewayExtension.spec.extAuth.grpcService`, `failOpen: false`, `statusOnError: 503`,
and route `TrafficPolicy.spec.extAuth.contextExtensions` as follows:

| mode | Behavior |
| --- | --- |
| `saml` | Require a session; optional `group` and `twoFactor: "true"` constraints |
| `optional` | `/whoami`: a 401 clears identity and allows anonymous access |
| `guest` | `/contact-us`: a 401 redirects to `/contact-us/guest` |
| `deny` | ListenerSet HTTPS default: always 403 unless a route overrides the policy |

All policy values are strings. Omitted/unknown modes and unknown policy keys deny
access. Group and 2FA constraints are valid only for `saml`. A group denial stays
403; only a 401 initiates login. Helper failures, unexpected status codes and
malformed identity responses return 503, including on optional routes. Redirects
are relative to an allowlisted HTTPS host and preserve the original path/query in
`rd`. The helper is always called with GET, without the application's request body.

Successful checks overwrite both `X-Saml-*` and `X-Forwarded-User/Groups` identity
families. Anonymous checks remove them. Certificate and authorization-result
headers are removed in both cases; the application's `Authorization` header is
preserved. Do not add a later route filter that removes the verified SAML headers.
Public/app-managed routes instead need explicit header removal and disabled extAuth.

Health is process health; it does not claim the SAML helper or IdP is available.
The service never logs cookies, JWTs, response identities or request bodies. Use
gateway auth/response metrics and access logs to monitor denials and helper errors.

Local tests cover the wire protocol and helper contract. Before DNS cutover,
verify actual kgateway header ordering, policy acceptance, SAML login/ACS/logout,
expired/tampered cookies, browser query return, guest forms and anonymous whoami.
