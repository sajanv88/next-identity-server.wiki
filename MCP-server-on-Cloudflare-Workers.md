Your MCP server keeps running on Cloudflare Workers, as it does today. Next-Identity Server adds one more way in: a person signs in, and Claude Desktop or Cursor calls your tools as them. API keys and x402 payments keep working exactly as now.

```mermaid
flowchart LR
    claude["Claude Desktop<br/>Cursor"]
    script["Your customer's code<br/>(API key)"]
    agent["An agent with a wallet<br/>(USDC on Base, x402)"]
    idp["Next-Identity Server<br/>sign-in and consent"]
    worker["Your MCP server<br/>Cloudflare Worker"]

    claude -- "1. calls your tools, is told where to sign in" --> worker
    claude -- "2. the person signs in and allows it" --> idp
    idp -- "3. an access token for your server" --> claude
    claude -- "4. calls again with the token" --> worker
    script -- "API key" --> worker
    agent -- "x402 payment" --> worker
    worker -.->|"checks tokens with the server's public keys, kept for 10 minutes"| idp
```

What happens on each call to your Worker:

| The call carries | Your Worker |
| --- | --- |
| An x402 payment | hands it to your x402 handling, unchanged |
| An API key (`Authorization: Bearer sk_…` or `x-api-key`) | looks it up as today |
| An access token from Next-Identity Server | checks it locally: signature, issuer, that it was issued for your server, that it hasn't expired, and the scope |
| Nothing | answers 401 with the address of its metadata, which is how Claude and Cursor find where to sign in |

Checking a token makes no call to the auth server. The Worker fetches the server's public keys once and keeps them for ten minutes. A token that fails any check gets a 401 (403 for a missing scope). If the keys can't be fetched, the answer is 503: the call is refused, never let through.

## In your Worker

```sh
npm i nextidp
```

[`auth.ts`](#authts) is the whole integration. It runs on Workers without `nodejs_compat`. [`index.ts`](#indexts) shows it around an MCP handler: replace `handleMcp`, `findApiKey` and `hasPayment` with what you have today. With Cloudflare's `agents` package, put the caller in `ctx.props` and call `MyMcp.serve("/mcp").fetch(request, env, ctx)`.

Two variables in `wrangler.jsonc`, neither of them secret:

```jsonc
{
  "vars": {
    "IDP_ISSUER": "https://auth.example.com",
    "MCP_RESOURCE": "https://mcp.example.com/mcp"
  }
}
```

`MCP_RESOURCE` must match the auth server's setting character for character, trailing slash included.

Each tool gets a `caller`:
- **A person:** `{ kind: "person", userId, clientId, scopes }`. `userId` is stable, so use it to look up their data.
- **An API key:** `{ kind: "api-key", customerId }`.
- **A payment:** `{ kind: "x402" }`.

## On Next-Identity Server

The deployment's admin sets:

| Setting | Value | Why |
| --- | --- | --- |
| `OAUTH_RESOURCES` | `https://mcp.example.com/mcp mcp` | Your server, marked as an MCP server. Tokens are issued only for it. |
| `OAUTH_API_SCOPES` | `mcp:tools` | The scope your tools need. People see it on the consent screen. |
| `MCP_CLIENT_HOSTS` | `claude.ai` | Claude identifies itself with a client document hosted on claude.ai; this allows it. |
| `CLIENT_REGISTRATION` | `open`, or `token` | Cursor has no client document and registers itself instead. `token` only allows registrations that bring a token an admin issued. |

Nobody has to register Claude or Cursor by hand. People see a consent screen naming the app and your server the first time, and can sign out of it from their profile.

## One decision for you

Claude Desktop and Cursor start signing in only when the first call gets a **401** naming the metadata. An x402 agent starts paying only when it gets a **402** with your payment terms. An unauthenticated request can get only one of them.

The code answers 401, so people can sign in. If your agents depend on a 402 for an unauthenticated call, answer 402 there instead, by returning your x402 response before the token check. Then serve people on their own address (for example `/mcp` for Claude and Cursor, and `/mcp/paid` for agents), because a client that never sees the 401 never signs in.

## The code

### auth.ts

```ts
import { type AccessToken, type Idp, IdpError, idp, isTokenError } from "nextidp";

// Who may call the MCP server, decided before the request reaches it:
//   1. Claude Desktop, Cursor and other MCP clients: a person signs in on Next-Identity Server and
//      the client sends the access token it got. The Worker checks it locally with the server's
//      published keys; no call to the auth server per request.
//   2. A customer's own code: the API key you already issue.
//   3. An agent with no key: an x402 payment, which your existing x402 handling settles.
// Anything else gets a 401 that tells an MCP client where to sign in.

export type AuthEnv = {
  /** The Next-Identity Server deployment, e.g. https://auth.example.com. */
  IDP_ISSUER: string;
  /**
   * This MCP server's URL, exactly as listed in the auth server's OAUTH_RESOURCES, e.g.
   * https://mcp.example.com/mcp. Tokens must be issued for it.
   */
  MCP_RESOURCE: string;
};

export type Caller =
  | { kind: "person"; userId: string; clientId: string | undefined; scopes: string[] }
  | { kind: "api-key"; customerId: string }
  | { kind: "x402" };

export type AuthOptions<Env> = {
  /** The scopes every signed-in call needs. Also offered to MCP clients in the metadata. */
  scopes: readonly string[];
  /** Shown to people on the consent screen and in the metadata. */
  name: string;
  /** Your existing check: the customer an API key belongs to, or null. */
  findApiKey(key: string, env: Env): Promise<string | null>;
  /** Tells your keys from Next-Identity Server's tokens, e.g. key => key.startsWith("sk_"). */
  isApiKey(key: string): boolean;
  /** Whether the request carries an x402 payment for your existing x402 handling. */
  hasPayment(request: Request): boolean;
};

let auth: Idp | undefined;

function identity<Env extends AuthEnv>(env: Env, options: AuthOptions<Env>): Idp {
  auth ??= idp({
    issuer: env.IDP_ISSUER,
    audience: env.MCP_RESOURCE,
    resourceMetadata: { scopes: options.scopes, name: options.name },
    // Settings come from the bindings only, never from process.env.
    env: {},
  });
  return auth;
}

function apiKeyOf(request: Request, isApiKey: (key: string) => boolean): string | undefined {
  const header = request.headers.get("x-api-key")?.trim();
  if (header) return header;
  const bearer = request.headers.get("authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1];
  return bearer && isApiKey(bearer) ? bearer : undefined;
}

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });
}

function person(token: AccessToken): Caller {
  return {
    kind: "person",
    userId: token.subject ?? "",
    clientId: token.clientId,
    scopes: token.scopes,
  };
}

/**
 * Answers the metadata request and refused calls itself, and hands every allowed call to
 * `next` with who made it.
 */
export async function withAuth<Env extends AuthEnv>(
  request: Request,
  env: Env,
  options: AuthOptions<Env>,
  next: (caller: Caller) => Promise<Response>,
): Promise<Response> {
  const server = identity(env, options);

  // /.well-known/oauth-protected-resource/mcp: where Claude and Cursor learn the auth server.
  const metadata = server.resourceMetadataResponse(request);
  if (metadata) return metadata;

  if (options.hasPayment(request)) return next({ kind: "x402" });

  const key = apiKeyOf(request, options.isApiKey);
  if (key) {
    const customerId = await options.findApiKey(key, env);
    return customerId
      ? next({ kind: "api-key", customerId })
      : json(401, { error: "invalid_api_key" });
  }

  try {
    const token = await server.verifyBearer(request.headers.get("authorization"), {
      scopes: options.scopes,
    });
    return next(person(token));
  } catch (error) {
    // No token, a bad one, or too few scopes: 401 or 403 with the challenge that starts sign-in.
    if (isTokenError(error)) return server.tokenErrorResponse(error);
    // The auth server's keys couldn't be read: refuse, never let the call through.
    const code = error instanceof IdpError ? error.code : "unavailable";
    return json(503, { error: code }, { "retry-after": "5" });
  }
}
```

### index.ts

```ts
import { type AuthEnv, type Caller, withAuth } from "./auth";

// An example Worker: replace `handleMcp` with your existing MCP handler, and the two hooks with
// your existing API key and x402 checks. With Cloudflare's `agents` package, put the caller in
// `ctx.props` and call `MyMcp.serve("/mcp").fetch(request, env, ctx)` instead.

type Env = AuthEnv & {
  API_KEYS: KVNamespace;
};

async function handleMcp(request: Request, env: Env, caller: Caller): Promise<Response> {
  // Each tool can check `caller`: a person's `scopes`, a customer's id, or a paid call.
  return new Response(JSON.stringify({ ok: true, caller: caller.kind }), {
    headers: { "content-type": "application/json" },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return withAuth(
      request,
      env,
      {
        scopes: ["mcp:tools"],
        name: "Example MCP",
        isApiKey: (key) => key.startsWith("sk_"),
        findApiKey: async (key, env) => env.API_KEYS.get(key),
        hasPayment: (request) =>
          request.headers.has("x-payment") || request.headers.has("payment-signature"),
      },
      (caller) => handleMcp(request, env, caller),
    );
  },
} satisfies ExportedHandler<Env>;
```
