# AuthFI .NET SDK

Official .NET SDK for [AuthFI](https://authfi.io), the identity control plane.

## Install

The package is not on NuGet yet. Until it is, add the project from source:

```bash
git clone https://github.com/authfi/authfi-dotnet-sdk
dotnet add reference authfi-dotnet-sdk/AuthFI.csproj
```

## Quick start: protect an API

```csharp
// The project's issuer, and the audience of the API this server is: its own client id.
var auth = new AuthFIClient("https://acme.authfi.io", audience: "api_orders");

// ASP.NET Core minimal API
app.MapGet("/api/users", (HttpContext ctx) => {
    var user = auth.Authenticate(ctx);
    auth.RequirePermissions(user, "read:users");
    return Results.Ok(users);
});
```

## What is checked

`VerifyToken`, `VerifyTokenAsync` and `Authenticate` accept an access token only when all of these hold:

- it is a signed JWT (three parts, at most 16 KiB) whose `typ` is `at+jwt`, so an ID token is refused;
- its `alg` is RS256, PS256, ES256 or EdDSA (and ML-DSA-44 or ML-DSA-44-Ed25519 once you name them) and fits the key the issuer publishes under the
  token's `kid`. Agent, CIBA and delegated tokens are EdDSA; `none` and HMAC algorithms are refused (see
  [Algorithms](#algorithms));
- the signature verifies against the keys in the issuer's `jwks_uri`, found through
  `<issuer>/.well-known/oauth-authorization-server`. Keys come from nowhere else; the token's own `jwk`, `jku` and `x5u` are ignored;
- `iss` equals the issuer, `aud` contains the audience you configured, `exp` has not passed, `nbf` and `iat` are not in the future
  (60 seconds of leeway by default), and `sub` and `tenant_id` are present;
- a token bound to a key (`cnf`) or a mission (`authfi_mandate`) and a chain of actors are refused as Bearer tokens.

### Algorithms

| `alg` | Signature | Key source |
|---|---|---|
| `RS256`, `PS256`, `ES256`, `EdDSA` | classical | the issuer's `jwks_uri` |
| `ML-DSA-44` | pure ML-DSA-44 (FIPS 204) | the issuer's PQ key set (`authfi_pq_jwks_uri`, else `<issuer>/.well-known/jwks-pq.json`), `kty` `AKP` |
| `ML-DSA-44-Ed25519` | composite: ML-DSA-44 and Ed25519 over the same message, 2,484 bytes | the PQ key set, `kty` `AKP` |

The two ML-DSA algorithms are checked only against the PQ key set, by `kid`, and the key must carry the same `alg` as
the token. The composite is accepted only when both signatures verify; it is never checked as a classical token. If the
PQ key set cannot be fetched the token is refused (`jwks_unavailable`, 503). The ML-DSA code is Bouncy Castle for .NET
(`BouncyCastle.Cryptography` 2.7.0, managed, no OpenSSL needed). A composite token is about 3.9 KB, so size header limits
for it.

The app pins the algorithm; the token never chooses it. By default (`AuthFIVerifierOptions.Algorithms` unset) a verifier
accepts the classical four only, so an ML-DSA token is refused until you name one. Naming any pins the verifier to exactly
the names given (classical passes only if also named, for a migration window), and a token whose `alg` is not named is
refused before any key is fetched. An empty list, `none` or an unknown name is an `AuthFIConfigurationException`.

### ML-DSA-87 agent tokens (opt-in)

AuthFI can sign an agent's access token with the project's ML-DSA-87 key. Set `AuthFIVerifierOptions.AcceptMlDsa87AgentTokens = true`
to verify them (with `Algorithms` unset it adds ML-DSA-87 to the classical four; with `Algorithms` set, name `ML-DSA-87` in it); it is off by default, and then `ML-DSA-87` is on no allow-list and its keys are not read, so an existing app
behaves as before. When on, the verifier also accepts `ML-DSA-87` (pure FIPS 204, empty context, no pre-hash), by the same rules as
ML-DSA-44: the key found by `kid` in the PQ key set (`kty` `AKP`, `alg` `ML-DSA-87`, 2,592-byte public key) fixes the algorithm, the
token header must equal it, and there is no fallback to another key or algorithm. A signature is 4,627 bytes, so a token is about
6.4 KB: size header limits for it. An ML-DSA-87 key never verifies an ML-DSA-44 or composite token, or the reverse.

A refusal throws `AuthFIException` with a stable `Code` (for example `token_expired`, `token_audience_mismatch`) and the HTTP `Status` to answer with.

The audience is required. AuthFI's own audiences, meaning the issuer, any URL on its host and the first-party client ids,
are refused when the verifier is built, because accepting one would let a token minted for the AuthFI gateway be replayed at your API.
Mint tokens for your API with `resource=<your API's client id>`.

Pin the tenant when you know it:

```csharp
var options = new AuthFIVerifierOptions { Issuer = "https://acme.authfi.io", ExpectedTenantId = "4e46e0c4-..." };
options.Audiences.Add("api_orders");
var auth = new AuthFIClient(options);
```

## Secrets

`Secret` holds a token or key. `ToString`, string interpolation, JSON and the debugger all show `Secret(****)`; the value
leaves only through `Reveal()`. A verified `AuthFIClaims` keeps no raw token, and an `AuthFIException` never carries token content.
`Verify` and `VerifyAsync` accept a `Secret` or a string.

## Agents

An AI agent has its own key and gets its own token; no secret is shared with the framework that runs it.

```csharp
using AuthFI.Agents;

// Environment: AUTHFI_ISSUER, AUTHFI_AGENT_ID, AUTHFI_AGENT_KEY (PEM) or AUTHFI_AGENT_KEY_FILE, AUTHFI_AGENT_KEY_ID.
var agent = AgentAuth.FromEnvironment();

// The agent's own access token for an API it has been granted. Cached until a minute before it expires.
Secret token = await agent.GetTokenAsync(resource: "api_orders");

// Per-request credentials for an HttpClient (the gateway, an MCP transport): nothing holds the token.
var http = new HttpClient(new AuthFIBearerHandler(agent));
```

A key file named by `AUTHFI_AGENT_KEY_FILE` must be closed to others (at most read for its owner's group). Keys are Ed25519, P-256 or RSA 2048 to 4096 bits: `AgentKey.Generate("EdDSA")`, `AgentKey.Load(pem)`, `key.PublicJwk()`.

Acting for a person, with their consent on their own device (CIBA), or from a token they hold (RFC 8693):

```csharp
var ask = await agent.BackchannelAuthorizeAsync("ann@example.com", "Refund order 4411");
DelegatedToken delegated = await agent.AwaitUserTokenAsync(ask);          // or poll yourself: agent.PollAsync(ask)
DelegatedToken viaExchange = await agent.ExchangeAsync(personToken, resource: "api_orders");
// delegated.Person, delegated.Agent, delegated.Token (a Secret)
```

Read the gateway's answer to a tool call one way:

```csharp
GatewayAnswer answer = GatewayAnswer.Read(callToolResultJson);
// Allowed, Refused (Code, Reason, RequiredScope) or ApprovalRequired (ApprovalId, kept away from the model).
// answer.ModelText() is what a model may read.
```

A 401 from the gateway throws `AuthFIAgentRevokedException` and a 403 `AuthFIRefusedException`, so an app can tell a revoked agent from a bug.
Tokens, keys and approval handles are `Secret` values and never appear in `ToString`, JSON or exception text.

## Permission and role checks

```csharp
auth.RequirePermissions(user, "read:users");   // all of them
auth.RequireRole(user, "admin");               // any of them
```

## Tests

```bash
dotnet test tests/AuthFI.Tests
```

## License

Apache-2.0
