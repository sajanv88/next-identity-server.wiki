Your MCP server keeps running on Cloudflare Workers, as it does today. A wrapper in front of its fetch handler adds one more way in: a person signs in on Next-Identity Server, and Claude Desktop or Cursor calls the tools as them. On their first call the Worker creates an API key for them, and every call after that is charged to that key, like any other key. API keys and x402 payments go through unchanged.

```mermaid
flowchart LR
    client["Claude Desktop<br/>Cursor"]
    idp["Next-Identity Server<br/>sign-in and consent"]
    wrapper["withAuth<br/>(the wrapper)"]
    handler["Your existing handler<br/>charges the key"]
    db[("person_keys<br/>sub → key")]

    client -- "1. calls /mcp, gets a 401 naming the metadata" --> wrapper
    client -- "2. the person signs in and allows your server" --> idp
    idp -- "3. an access token for your server" --> client
    client -- "4. calls again with the token" --> wrapper
    wrapper -- "5. finds or creates the person's key" --> db
    wrapper -- "6. X-API-Key: sk_…" --> handler
    keys["API key or x402"] -- "unchanged" --> wrapper
```

## What each call to /mcp gets

| The call carries | The wrapper |
| --- | --- |
| An x402 payment | passes it to the handler unchanged |
| One of your API keys (`X-API-Key`, or `Authorization: Bearer sk_…`) | passes it to the handler unchanged |
| An access token from Next-Identity Server | checks it, then passes the call on with the person's key in `X-API-Key` and the token removed |
| Nothing | answers **401** with a `WWW-Authenticate` header naming the metadata, which is how Claude and Cursor find where to sign in |

Other paths aren't touched. If `/mcp` with no key answers anything else today (say, a normal reply saying the key is missing), it now gets a 401 instead, because only a 401 makes an MCP client start signing in.

## What a sign-in gives you

The access token is a JWT signed with RS256 (`typ: at+jwt`). The wrapper checks it inside the Worker against the server's public keys at `https://auth.example.com/jwks`, which it fetches once and keeps for ten minutes. It doesn't call the auth server on each request.

| Claim | Value |
| --- | --- |
| `iss` | `https://auth.example.com` |
| `aud` | `https://mcp.example.com/mcp` (a token for any other server is refused) |
| `sub` | the person's id, a UUID that never changes for them. This is the key in `person_keys`. |
| `scope` | `mcp:tools` (required, or the answer is 403) |
| `client_id`, `azp` | the app they signed in through (Claude or Cursor) |
| `sid` | their sign-in session |
| `exp`, `iat`, `jti` | expiry (10 minutes after issue by default), issue time, a unique id |

There's no email in the token, which fits the sub → key mapping. Claude and Cursor refresh tokens themselves.

Because tokens are checked locally, a person an admin disables or signs out keeps working until their current token expires, at most 10 minutes. After that the refresh is refused and they get a 401.

## In your Worker

```sh
npm i nextidp
```

Three files:

- `src/auth.ts` is the wrapper. It runs on Workers without `nodejs_compat`.
- `src/person-keys.ts` is the sub → key mapping in D1. If two first calls race, both create a key, one is kept, and the other is revoked.
- `src/index.ts` shows the wiring. Replace `handleRequest`, `createApiKey` and `revokeApiKey` with your own functions.

The mapping table is `migrations/0001_person_keys.sql`:

```sh
wrangler d1 migrations apply <your database> --remote
```

If your Worker's database isn't D1, `keyForPerson` is the only part to port: one read, one insert that ignores a conflict, then one more read.

`person_keys` holds working keys, so protect it as you protect the keys themselves. A new key starts with whatever balance your key creation gives it, so give new keys some credit while you test.

Settings in `wrangler.jsonc`, neither of them secret:

```jsonc
{
  "vars": {
    "IDP_ISSUER": "https://auth.example.com",
    "MCP_RESOURCE": "https://mcp.example.com/mcp"
  },
  "d1_databases": [{ "binding": "DB", "database_name": "…", "database_id": "…" }]
}
```

`MCP_RESOURCE` must match the auth server's setting character for character, with no trailing slash.

## On Next-Identity Server

The deployment's admin sets:

| Setting | Value |
| --- | --- |
| `OAUTH_RESOURCES` | `https://mcp.example.com/mcp mcp` |
| `OAUTH_API_SCOPES` | `mcp:tools` |
| `MCP_CLIENT_HOSTS` | `claude.ai` (Claude identifies itself with a document hosted there) |
| `CLIENT_REGISTRATION` | `open` (Cursor registers itself) |

Nobody registers Claude or Cursor by hand. Any account on the server can sign in; a plain user is enough.

## Test plan

Against your Worker, here `https://mcp.example.com`:

1. **Metadata.** `GET /.well-known/oauth-protected-resource/mcp` returns `resource` = your Worker's `/mcp`, `authorization_servers` = `["https://auth.example.com"]` and `scopes_supported` = `["mcp:tools"]`.
2. **No credentials.** `POST /mcp` with an `initialize` body returns 401, with `WWW-Authenticate: Bearer … resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`.
3. **Keys and payments unchanged.** A `tools/call` with `X-API-Key: sk_…`, then with `Authorization: Bearer sk_…`, works and charges that key as today. An x402 call works as today.
4. **Claude Desktop.** Settings → Connectors → Add custom connector, with the URL `https://mcp.example.com/mcp`. A browser opens the auth server's sign-in. Sign in with a test account. The consent screen names Claude and `mcp:tools`. Allow it, and the tools appear.
5. **First call.** Run one tool. `person_keys` now has one row for that account's `sub`, and that key's balance went down by one call's price.
6. **Cursor, same person.** Add `{ "mcpServers": { "example-mcp": { "url": "https://mcp.example.com/mcp" } } }` to `~/.cursor/mcp.json`, sign in with the same account, and run a tool. No new row: the same key is charged.
7. **Refusals.** A token issued for another server, an expired token, or a forged one gets 401. A token without `mcp:tools` gets 403. None of them reaches the handler or charges a key.
8. **Disabled account.** An admin disables the test account on the auth server's Users page. Within 10 minutes Claude's calls get a 401, and signing in again is refused.
9. **Live server untouched.** If you tested on a copy, the live server behaves as before.

## One decision for you

Claude Desktop and Cursor start signing in only when the first call gets a 401 naming the metadata. An x402 agent starts paying only when it gets a 402 with your payment terms. A request with no credentials can get only one of them.

The wrapper answers 401, so people can sign in. If your agents rely on a 402 for a call with no credentials, keep them on their own address (for example `/mcp/paid`): the wrapper only guards the exact `MCP_RESOURCE` path, so any other path reaches your handler as today.

## The code

### src/auth.ts

```ts
import { type AccessToken, type Idp, IdpError, idp, isTokenError } from "nextidp";

// Runs in front of the Worker's existing fetch handler, on the MCP path only:
//   1. An x402 payment or one of your API keys: passed through unchanged.
//   2. An access token from Next-Identity Server (Claude Desktop, Cursor): checked locally with
//      the server's published keys, then passed on with the person's own API key in
//      X-API-Key, so the handler charges that key as it charges any other.
//   3. Nothing: a 401 that tells an MCP client where to sign in.

export type AuthEnv = {
  /** The Next-Identity Server deployment, e.g. https://auth.example.com. */
  IDP_ISSUER: string;
  /** This MCP server's URL, exactly as listed in the auth server's OAUTH_RESOURCES. */
  MCP_RESOURCE: string;
};

export type AuthOptions<Env> = {
  /** The scopes every signed-in call needs. Also offered to MCP clients in the metadata. */
  scopes: readonly string[];
  /** Shown to people on the consent screen and in the metadata. */
  name: string;
  /** Tells a API key from an access token. */
  isApiKey(value: string): boolean;
  /** Whether the request carries an x402 payment for the existing x402 handling. */
  hasPayment(request: Request): boolean;
  /** The person's API key, created on their first call. `userId` is the token's `sub`. */
  keyForPerson(userId: string, env: Env): Promise<string>;
};

let auth: Idp | undefined;

function identity<Env extends AuthEnv>(env: Env, options: AuthOptions<Env>): Idp {
  auth ??= idp({
    issuer: env.IDP_ISSUER,
    audience: env.MCP_RESOURCE,
    resourceMetadata: { scopes: options.scopes, name: options.name },
    env: {},
  });
  return auth;
}

function carriesApiKey(request: Request, isApiKey: (value: string) => boolean): boolean {
  if (request.headers.get("x-api-key")?.trim()) return true;
  const bearer = request.headers.get("authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1];
  return bearer !== undefined && isApiKey(bearer);
}

function asKeyHolder(request: Request, key: string): Request {
  const headers = new Headers(request.headers);
  headers.delete("authorization");
  headers.set("x-api-key", key);
  return new Request(request, { headers });
}

function refuse(status: number, error: string, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify({ error }), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });
}

export async function withAuth<Env extends AuthEnv>(
  request: Request,
  env: Env,
  options: AuthOptions<Env>,
  handler: (request: Request) => Promise<Response>,
): Promise<Response> {
  const server = identity(env, options);

  // /.well-known/oauth-protected-resource/mcp: where Claude and Cursor learn the auth server.
  const metadata = server.resourceMetadataResponse(request);
  if (metadata) return metadata;

  if (new URL(request.url).pathname !== new URL(env.MCP_RESOURCE).pathname) return handler(request);
  if (options.hasPayment(request) || carriesApiKey(request, options.isApiKey)) {
    return handler(request);
  }

  let token: AccessToken;
  try {
    token = await server.verifyBearer(request.headers.get("authorization"), {
      scopes: options.scopes,
    });
  } catch (error) {
    // No token, a bad one, or too few scopes: 401 or 403 with the challenge that starts sign-in.
    if (isTokenError(error)) return server.tokenErrorResponse(error);
    // The auth server's keys couldn't be read: refuse, never let the call through.
    return refuse(503, error instanceof IdpError ? error.code : "unavailable", {
      "retry-after": "5",
    });
  }

  // A service's own token (client credentials) has no person to charge.
  if (token.isService || !token.subject) return refuse(403, "person_required");
  return handler(asKeyHolder(request, await options.keyForPerson(token.subject, env)));
}
```

### src/person-keys.ts

```ts
// sub → API key, in the Worker's D1 database (migrations/0001_person_keys.sql).
// The table holds working keys: protect it as you protect the keys themselves.

export type KeyIssuer = {
  /** Creates a API key for a signed-in person and returns it. */
  create(userId: string): Promise<string>;
  /** Revokes a key that lost a race: two first calls created one each, the other was kept. */
  revoke(key: string): Promise<void>;
};

async function storedKey(db: D1Database, userId: string): Promise<string | null> {
  return db
    .prepare("SELECT api_key FROM person_keys WHERE user_id = ?")
    .bind(userId)
    .first<string>("api_key");
}

export async function keyForPerson(
  db: D1Database,
  userId: string,
  issuer: KeyIssuer,
): Promise<string> {
  const existing = await storedKey(db, userId);
  if (existing) return existing;

  const created = await issuer.create(userId);
  await db
    .prepare(
      "INSERT INTO person_keys (user_id, api_key) VALUES (?, ?) ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(userId, created)
    .run();

  const kept = await storedKey(db, userId);
  if (!kept) throw new Error("person_keys: the key wasn't stored");
  if (kept !== created) await issuer.revoke(created);
  return kept;
}
```

### src/index.ts

```ts
import { type AuthEnv, withAuth } from "./auth";
import { keyForPerson } from "./person-keys";

// The Worker's entry point. Replace the three declared functions with what the Worker does
// today; `handleRequest` is the existing fetch handler, unchanged.

type Env = AuthEnv & {
  DB: D1Database;
};

declare function handleRequest(
  request: Request,
  env: Env,
  ctx: ExecutionContext,
): Promise<Response>;
declare function createApiKey(env: Env, label: string): Promise<string>;
declare function revokeApiKey(env: Env, key: string): Promise<void>;

export default {
  async fetch(request, env, ctx) {
    return withAuth(
      request,
      env,
      {
        scopes: ["mcp:tools"],
        name: "Example MCP",
        isApiKey: (value) => value.startsWith("sk_"),
        hasPayment: (request) =>
          request.headers.has("x-payment") || request.headers.has("payment-signature"),
        keyForPerson: (userId, env) =>
          keyForPerson(env.DB, userId, {
            create: () => createApiKey(env, `Next-Identity ${userId}`),
            revoke: (key) => revokeApiKey(env, key),
          }),
      },
      (request) => handleRequest(request, env, ctx),
    );
  },
} satisfies ExportedHandler<Env>;
```

### migrations/0001_person_keys.sql

```sql
-- One API key per person who signs in through Next-Identity Server.
-- user_id is the access token's sub: a UUID that never changes for that person.
CREATE TABLE person_keys (
  user_id TEXT PRIMARY KEY,
  api_key TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
```
