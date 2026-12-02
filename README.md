# better-auth-oauth-forward-proxy

An unofficial [Better Auth](https://better-auth.com) plugin for OAuth sign-in on
preview and dev deployments. Its trust model differs from the official
[`oAuthProxy`](https://better-auth.com/docs/plugins/oauth-proxy). **Production
only forwards the provider's callback** to the deployment that started the flow.
That deployment then does its own token exchange against its own database.

```
npm i better-auth-oauth-forward-proxy
```

## Why

An OAuth provider accepts callbacks only on the redirect URIs you registered.
Preview deployments get new URLs all the time, so the usual answer is to
register production only, and have production relay the sign-in to the
preview.

The official plugin does the whole token exchange on production. It then
sends an encrypted profile back to the preview. To get there it packs a
double-encrypted state cookie into the OAuth `state` parameter. On one preview
that `state` came to 2,202 characters, and X rejected the authorize request
([better-auth#9408](https://github.com/better-auth/better-auth/issues/9408)).
X does not document its limit.

This plugin's `state` carries only the original state, the originating origin
and an issued-at time. It measures 268–418 characters for origins of 21–90
characters. A test holds it under this package's own budget of 500 characters.
That budget is not a claim about any provider's limit.

## How it works

```
browser          preview                         production                    provider
   │ sign in ──► before: baseURL := production
   │             after:  redirect_uri := production/callback/x
   │                     state := Enc({ state, origin: preview, issued-at })
   │ ◄── 302 authorize ─────────────────────────────────────────────────────────►│
   │ ───────────────────────────────── consent ─────────────────────────────────►│
   │ ◄────────────────────────────────── 302 production/callback/x?code&state ───│
   │ ──────────────────────────────────────────► unwrap state
   │                                               not ours   → normal callback
   │                                               refused    → error page
   │ ◄── 302 preview/callback/x?code&state=… ─── ok         → forward
   │ ──► preview: token exchange with production's redirect_uri,
   │     verified against the preview's own state cookie and PKCE verifier
   │     → session on the preview
```

Production never sees a token, a profile or a session, and writes nothing to
its database for a proxied sign-in.

## Usage

Add the plugin to **every** deployment: production, previews and local dev.

```ts
import { betterAuth } from 'better-auth'
import { oAuthForwardProxy } from 'better-auth-oauth-forward-proxy'

export const auth = betterAuth({
  // ...
  trustedOrigins: [
    'https://myapp.com',
    // Production forwards only to origins listed here: list your own previews.
    'https://myapp-git-*-myteam.vercel.app',
    'http://localhost:3000',
  ],
  plugins: [
    oAuthForwardProxy({
      productionURL: 'https://myapp.com',
      // On previews and in dev: this deployment's own URL.
      currentURL: process.env.APP_URL,
      secret: process.env.OAUTH_PROXY_SECRET,
    }),
  ],
})
```

`oAuthProxy` is exported as an alias, and the option names match the official
plugin's. The setup still differs, so read the checklist below.

### Setup checklist

1. **Give every deployment one dedicated proxy `secret`**, and give each
   environment its **own** `BETTER_AUTH_SECRET`. Anyone who holds a
   `BETTER_AUTH_SECRET` can forge sessions on every deployment that shares it,
   through Better Auth's cookie cache, whatever this plugin does. A dedicated
   proxy secret alone mints nothing. When `secret` is not set, the plugin falls
   back to the auth secret, as the official plugin does.
2. **Give every deployment the provider's client ID and client secret.** Each
   deployment does its own token exchange. (The official plugin needs the
   client secret on production only. This is the real cost of this design.)
3. **List your preview and dev origins in production's `trustedOrigins`.**
   Production forwards a callback only to an origin `trustedOrigins` accepts.
   List **your own** patterns, such as `https://myapp-git-*-myteam.vercel.app`.
   **Never use a platform-wide wildcard such as `https://*.vercel.app`.**
   Anyone can deploy there, and the forward allowlist is only as tight as this
   list.
4. **Tell each preview where it is.** Set `currentURL` to the preview's own
   URL. Alternatively, point its `BETTER_AUTH_URL` / `baseURL` at itself **and
   pass `productionURL` explicitly**: `productionURL` also defaults to
   `BETTER_AUTH_URL`, so without it the preview would take itself for
   production and never proxy. The official
   plugin's setup points every preview's `BETTER_AUTH_URL` at production and
   reads the preview's address from the request. This plugin never trusts a
   request's host that way (see [Security](#security)). It logs
   `Set currentURL on this deployment` when it sees that setup.
5. **Register only production's callback URL** with the provider:
   `https://myapp.com/api/auth/callback/<provider>`.
6. **Use the same `basePath` everywhere.** The callback is forwarded to the same
   path on the deployment that started the flow.

### Runtime

- ESM only, with no CommonJS build. The module has no top-level await, so
  CommonJS code can `require()` it on Node 20.19+ and 22.12+.
- No runtime dependencies. It uses WebCrypto and reads env through
  `globalThis.process?.env`, so it runs where `process` does not exist.
- Peer dependency: `better-auth` `>=1.7.0 <2`. CI tests 1.7.0 and the latest
  1.7 release.

## Options

| Option | Default | |
|---|---|---|
| `productionURL` | `BETTER_AUTH_URL`, then the request's `baseURL` | The deployment registered with the provider. It forwards callbacks. Pass it explicitly on any deployment whose `BETTER_AUTH_URL` is not production's. |
| `currentURL` | the `baseURL` Better Auth resolved for the request | This deployment's own URL. Set it on previews whose `BETTER_AUTH_URL` points at production. |
| `secret` | the auth `secret` / `secrets` | `string \| SecretConfig`, shared by every deployment. Versioned configs rotate like Better Auth's own `secrets`. |
| `maxAge` | `600` | Seconds production keeps forwarding a state after it was issued. |
| `trustedRequestOrigins` | none | Other exact origins this deployment serves, each able to start its own flows. A request arriving on one is treated as coming from it. |
| `allowForwardTo` | `ctx.context.isTrustedOrigin` | `(origin) => boolean`. Which origins production may forward to. A function you pass replaces the default. |

**Why `maxAge` is 600 s:** it is Better Auth's own OAuth state lifetime. A
longer window buys nothing, because the deployment that started the flow would
reject the state anyway. A shorter one would refuse sign-ins Better Auth still
accepts, because the window includes the user's time on the provider's consent
screen. The official plugin's 60 s default covers a different hop: the
post-exchange payload sent from production back to the preview.

### Lower-level exports

`resolveProxyForwardTarget`, `proxiedBaseURL`, `resolveRequestOrigin` and
`getOrigin` are exported for apps that run the inbound half inside their own
hook. `resolveProxyForwardTarget` takes the configured `secret` and derives the
key itself. It returns `{ type: 'forward', url }`,
`{ type: 'refused', reason, origin }` or `null`.

## Choosing between this and the official plugin

These are two trust models, and each fits a different setup.

| | This plugin | Official `oAuthProxy` |
|---|---|---|
| Token exchange | on the deployment that started the flow | on production |
| Provider client secret needed on | every deployment | production only |
| What production sees | a forwarded code, useless without the preview's state cookie and PKCE verifier | tokens and the user profile |
| Database writes on production | none | none |
| `state` length | 268–418 characters measured | 2,202 characters seen on a preview |
| Preview's provider config (`mapProfileToUser`, sign-in options) | applied, since the preview runs its own callback | production's config runs the exchange |
| Preview setup | `currentURL` (or a self-pointing `BETTER_AUTH_URL` plus an explicit `productionURL`) | `BETTER_AUTH_URL` = production, current URL read from the request |

Pick the official plugin when previews must not hold the provider's client
secret. Pick this one when the `state` length matters, or when you want each
deployment to run its own provider configuration.

## Security

- **What the proxy secret can do.** Forwarding moves an authorization code, and
  a code is useless without the originating deployment's state cookie and PKCE
  verifier. A dedicated proxy secret on its own therefore cannot create a
  session. This holds only for a **dedicated** secret: if the proxy falls back
  to a `BETTER_AUTH_SECRET` shared across environments, that shared secret can
  already forge sessions.
- **The key.** The proxy never uses the secret directly. It derives a key with
  HKDF-SHA-256 (salt `better-auth-oauth-forward-proxy`, info
  `forward-state:v1`), per version of a `SecretConfig`. Its ciphertexts can
  therefore never be mistaken for Better Auth's own cookies or states, or the
  other way round.
- **The forward allowlist.** Production forwards only to an origin its
  `trustedOrigins` accept (or `allowForwardTo`), and only within `maxAge`.
  Without the allowlist, anyone holding the proxy secret could send a victim's
  authorization code to a host of their choosing. A refused callback goes to
  production's error URL (`onAPIError.errorURL`, else `<baseURL>/error`) with
  `error=oauth_proxy_forward_refused`, and production logs one warning naming
  the reason. The error URL is never read from the request.
- **How a request's own host is trusted.** The origin wrapped into `state` comes
  from, in order: an exact `trustedRequestOrigins` match, `currentURL`, then the
  `baseURL` Better Auth resolved. A `Host` or `X-Forwarded-Host` header can only
  select an origin you listed exactly. It is never matched against a
  `trustedOrigins` pattern, because anyone can deploy a host that matches
  `myapp-*.vercel.app`. Vendor variables such as `VERCEL_URL` are not read
  either: they name the per-deployment host, not the alias or custom domain the
  user signed in on, which holds the state cookie.
- **Provider errors** (`?error=access_denied&state=…`) are forwarded untouched,
  so the preview shows its own error page.

## Troubleshooting

- **`error=oauth_proxy_forward_refused` on production.** Production's log names
  the reason. Either the preview's origin is missing from production's
  `trustedOrigins`, or the user took longer than `maxAge`.
- **A state mismatch error on production after consent.** Production could not
  open the state, so it handled the callback as its own. Usually the
  deployments disagree on the proxy `secret`. This case is silent on purpose:
  every ordinary sign-in on production also has a state the proxy cannot open.
- **`Set currentURL on this deployment` in a preview's log.** The preview
  resolves its own URL as production's. Set `currentURL`, or point its
  `BETTER_AUTH_URL` at itself and pass `productionURL` explicitly.
- **`error=oauth_proxy_state_wrap_failed`.** The preview could not encrypt the
  state, usually because of an invalid `secret` config.

## Provider notes

- **X (Twitter):** the motivating case. The official plugin's long `state` was
  rejected on a preview. See
  [better-auth#9408](https://github.com/better-auth/better-auth/issues/9408).
- **`form_post` providers** (Apple, for example): callback parameters arriving
  in the POST body are forwarded as query parameters.
- **genericOAuth** providers sign in through `/sign-in/social` and call back to
  `/callback/:id` on Better Auth 1.7, so they work the same way. Leave the
  provider's `redirectURI` unset, so the plugin can point it at production.

## License

MIT
