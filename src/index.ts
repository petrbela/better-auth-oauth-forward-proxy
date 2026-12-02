import type { BetterAuthPlugin } from 'better-auth'
import { createAuthMiddleware } from 'better-auth/api'
import {
  type SecretConfig,
  symmetricDecrypt,
  symmetricEncrypt,
} from 'better-auth/crypto'

/**
 * How long a wrapped state stays forwardable, in seconds.
 *
 * 600 s is Better Auth's own OAuth state lifetime (`oauth2/state`:
 * `expiresAt: Date.now() + 6e5`). A longer window buys nothing, because the
 * originating deployment would reject the state anyway. A shorter one would
 * refuse flows Better Auth still accepts: this window covers the whole time the
 * user spends on the provider's consent screen. (The official `oAuthProxy`'s
 * 60 s default covers a different hop, the post-exchange payload sent from
 * production back to the preview.)
 */
const DEFAULT_MAX_AGE = 600

/** Seconds a state may be dated in the future before it is refused (clock skew). */
const CLOCK_SKEW = 10

/** Error code production redirects with when it refuses to forward an envelope. */
export const FORWARD_REFUSED_ERROR = 'oauth_proxy_forward_refused'

/** Error code a deployment redirects with when it cannot wrap the state. */
export const STATE_WRAP_FAILED_ERROR = 'oauth_proxy_state_wrap_failed'

/**
 * Where the initiation before-hook leaves the origins it resolved, for the
 * after-hook to read. A string property on the per-request `ctx.context`:
 * Better Auth deep-copies `ctx.context` when another plugin's before-hook
 * returns a context update, so a WeakMap keyed on the object (or a symbol key,
 * which the copy skips) would lose it before the after-hook runs.
 */
const CURRENT_ORIGIN_KEY = '__oauthForwardProxyCurrentOrigin'
const PRODUCTION_ORIGIN_KEY = '__oauthForwardProxyProductionOrigin'

export interface OAuthForwardProxyOptions {
  /**
   * The deployment registered with the provider as the redirect URI. It
   * receives every callback and forwards it to the deployment that started the
   * flow.
   *
   * Pass it explicitly on any deployment whose `BETTER_AUTH_URL` is not
   * production's, or that deployment takes itself for production.
   *
   * @default process.env.BETTER_AUTH_URL, then this request's `baseURL`
   */
  productionURL?: string
  /**
   * This deployment's own URL, the one the browser signs in on.
   *
   * Set it on every preview and dev deployment whose `BETTER_AUTH_URL` points
   * at production. A request header never decides it (see
   * `trustedRequestOrigins`).
   *
   * @default this request's `baseURL`, as Better Auth resolved it
   */
  currentURL?: string
  /**
   * The secret that wraps the origin into `state`. Every participating
   * deployment must share it. Prefer a dedicated value: each environment can
   * then keep its own `BETTER_AUTH_SECRET`.
   *
   * A key is derived from it (HKDF-SHA-256) and never used raw, so the wrapped
   * state cannot be confused with any of Better Auth's own ciphertexts.
   *
   * @default the auth instance's secret (`BETTER_AUTH_SECRET` / `secrets`)
   */
  secret?: string | SecretConfig
  /**
   * Seconds production keeps forwarding a wrapped state after it was issued.
   *
   * @default 600, Better Auth's own OAuth state lifetime
   */
  maxAge?: number
  /**
   * Other exact origins this deployment serves, each of which may start a flow
   * of its own. A request arriving on one of them is treated as coming from
   * it. Exact origins only: a request's host is caller-controlled, so it may
   * only ever select an origin listed here, never one matched by a pattern.
   */
  trustedRequestOrigins?: readonly string[]
  /**
   * Whether production may forward a callback to `origin`. A refused origin
   * gets `?error=oauth_proxy_forward_refused` on production's error URL.
   *
   * @default `ctx.context.isTrustedOrigin(origin)`: production's
   * `trustedOrigins` must list your preview and dev origins.
   */
  allowForwardTo?: (origin: string) => boolean
}

type OAuthSignInResponse = {
  redirect?: boolean
  url?: string | URL
}

type Env = Record<string, string | undefined>

/** Read through `globalThis` so runtimes without `process` don't crash. */
const readEnv = (name: string): string | undefined =>
  (globalThis as { process?: { env?: Env } }).process?.env?.[name] || undefined

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null

export const getOrigin = (s: string): string | null => {
  try {
    const origin = new URL(s).origin
    return origin === 'null' ? null : origin
  } catch {
    return null
  }
}

const replaceOrigin = (uri: string, fromOrigin: string, toOrigin: string) => {
  try {
    const url = new URL(uri)
    if (url.origin !== fromOrigin) return uri

    // Rebuilt rather than assigned: setting `url.host` to a host without a
    // port keeps the old port (`localhost:3000` -> `prod.example.com:3000`).
    return `${new URL(toOrigin).origin}${url.pathname}${url.search}${url.hash}`
  } catch {
    return uri
  }
}

const addErrorToURL = (url: string, error: string) => {
  try {
    const target = new URL(url)
    target.searchParams.set('error', error)
    return target.toString()
  } catch {
    const sep = url.includes('?') ? '&' : '?'
    return `${url}${sep}error=${encodeURIComponent(error)}`
  }
}

const getBodyURL = (body: unknown, key: 'callbackURL' | 'errorCallbackURL') => {
  if (!isRecord(body)) return null

  const value = body[key]
  return typeof value === 'string' ? value : null
}

type ErrorURLContext = {
  context: { baseURL: string; options: { onAPIError?: { errorURL?: string } } }
}

/** The app's own error page. Never read from the request. */
const getAppErrorURL = (ctx: ErrorURLContext) =>
  ctx.context.options.onAPIError?.errorURL ?? `${ctx.context.baseURL}/error`

/**
 * The error URL for a failure while STARTING a flow: the caller's own
 * `errorCallbackURL` or `callbackURL`, which Better Auth's origin check has
 * already validated for these endpoints.
 */
const getInitiationErrorURL = (ctx: ErrorURLContext & { body?: unknown }) =>
  getBodyURL(ctx.body, 'errorCallbackURL') ??
  getBodyURL(ctx.body, 'callbackURL') ??
  getAppErrorURL(ctx)

const getSignInResponse = (value: unknown): OAuthSignInResponse | null => {
  if (!isRecord(value)) return null

  const url = value.url
  if (typeof url !== 'string' && !(url instanceof URL)) return null

  return {
    ...value,
    url,
    redirect: typeof value.redirect === 'boolean' ? value.redirect : undefined,
  }
}

/** `/callback/:id` + `{ id: 'github' }` -> `/callback/github`. */
function resolvePath(
  path: string,
  params: Record<string, string | undefined> | undefined,
) {
  return path
    .split('/')
    .map((segment) =>
      segment.startsWith(':')
        ? encodeURIComponent(params?.[segment.slice(1)] ?? segment)
        : segment,
    )
    .join('/')
}

const encoder = new TextEncoder()
const KEY_SALT = encoder.encode('better-auth-oauth-forward-proxy')
const KEY_INFO = encoder.encode('forward-state:v1')

/** HKDF-SHA-256(secret) as 64 hex characters, with this package's own salt and info. */
async function deriveKey(secret: string): Promise<string> {
  const material = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    'HKDF',
    false,
    ['deriveBits'],
  )
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: KEY_SALT, info: KEY_INFO },
    material,
    256,
  )
  return Array.from(new Uint8Array(bits), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('')
}

/**
 * The key that wraps and unwraps `state`. Derived per version of a
 * `SecretConfig`, keeping `currentVersion` and `legacySecret`, so Better Auth
 * still writes its versioned envelope and secret rotation keeps working.
 */
async function deriveProxyKey(
  secret: string | SecretConfig,
): Promise<string | SecretConfig> {
  if (typeof secret === 'string') return deriveKey(secret)

  const keys = new Map<number, string>()
  for (const [version, value] of secret.keys) {
    keys.set(version, await deriveKey(value))
  }
  return {
    keys,
    currentVersion: secret.currentVersion,
    ...(secret.legacySecret && {
      legacySecret: await deriveKey(secret.legacySecret),
    }),
  }
}

/** The wrapped state: original state, originating origin, issued-at (seconds). Short keys keep `state` short. */
type Envelope = { s: string; o: string; t: number }

const parseEnvelope = (raw: string): Envelope | null => {
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch {
    return null
  }
  if (
    !isRecord(value) ||
    typeof value.s !== 'string' ||
    typeof value.o !== 'string' ||
    typeof value.t !== 'number'
  ) {
    return null
  }
  return { s: value.s, o: value.o, t: value.t }
}

export type ForwardRefusalReason = 'expired' | 'origin_not_allowed'

export type ProxyForwardTarget =
  | { type: 'forward'; url: string }
  | { type: 'refused'; reason: ForwardRefusalReason; origin: string }

/**
 * The inbound half of the proxy. It does its work on PRODUCTION.
 *
 * The provider always calls back to production, because that is the one
 * redirect URI registered with it. `state` is the only thing that survives the
 * round trip, so it carries the origin that started the flow. This unwraps it
 * and returns the URL to 302 to, with the provider's own parameters intact and
 * the ORIGINAL state restored. The deployment that started the flow then sees
 * an ordinary callback, which it verifies against its own stored state.
 *
 * - `null`: not a proxied callback, carry on. The state is missing, does not
 *   decrypt or parse, or names the origin already handling the request.
 * - `refused`: a genuine envelope that must not be forwarded, because it is
 *   older than `maxAge` or its origin fails `allowForwardTo`.
 * - `forward`: the URL to redirect to.
 */
export async function resolveProxyForwardTarget(opts: {
  /** Better Auth's `basePath`, the same on every deployment. */
  basePath: string
  /** The origin handling this request. */
  currentURL: string
  params: Record<string, string | undefined> | undefined
  /** The route template, `/callback/:id`. */
  path: string | undefined
  /** Query and body merged: a `form_post` provider sends the body. */
  query: Record<string, unknown>
  /** The configured proxy secret. The key is derived from it here. */
  secret: string | SecretConfig
  allowForwardTo: (origin: string) => boolean
  /** Seconds. @default 600 */
  maxAge?: number
  /** Milliseconds since the epoch. @default Date.now() */
  now?: number
}): Promise<ProxyForwardTarget | null> {
  const rawState = opts.query.state

  if (typeof rawState !== 'string' || !rawState || !opts.path) return null

  let envelope: Envelope | null

  try {
    envelope = parseEnvelope(
      await symmetricDecrypt({
        key: await deriveProxyKey(opts.secret),
        data: rawState,
      }),
    )
  } catch {
    // Not a wrapped state: fall through to the normal handler.
    //
    // Deliberately silent. Every ordinary sign-in callback on every deployment
    // lands here, because an unproxied `state` is not our envelope; a log line
    // would fire on every sign-in production serves. The cost is that a
    // genuine envelope we cannot open (deployments disagreeing on the proxy
    // secret) is indistinguishable from the normal case, and surfaces as a
    // failed sign-in instead.
    return null
  }

  if (!envelope) return null

  const wrappedOrigin = getOrigin(envelope.o)
  const currentOrigin = getOrigin(opts.currentURL)

  // Already home. Without this a flow that started here would 302 to itself
  // forever.
  if (!wrappedOrigin || wrappedOrigin === currentOrigin) return null

  // From here on it is unambiguously ours, so a refusal is named rather than
  // left to fail as Better Auth's generic state mismatch on the wrong host.
  const maxAge = opts.maxAge ?? DEFAULT_MAX_AGE
  const age = Math.floor((opts.now ?? Date.now()) / 1000) - envelope.t
  if (age > maxAge || age < -CLOCK_SKEW) {
    return { type: 'refused', reason: 'expired', origin: wrappedOrigin }
  }

  if (!opts.allowForwardTo(wrappedOrigin)) {
    return {
      type: 'refused',
      reason: 'origin_not_allowed',
      origin: wrappedOrigin,
    }
  }

  const params = new URLSearchParams()

  for (const [key, value] of Object.entries(opts.query)) {
    // Non-string values are the framework's own additions, never the
    // provider's; forwarding them would corrupt the callback.
    if (typeof value === 'string' && key !== 'state') params.set(key, value)
  }

  params.set('state', envelope.s)

  return {
    type: 'forward',
    url: `${wrappedOrigin}${opts.basePath}${resolvePath(opts.path, opts.params)}?${params}`,
  }
}

/**
 * The base URL a NON-production deployment presents while exchanging the code.
 *
 * The provider recorded production's `redirect_uri` when the flow started (see
 * the after-hook), and a token exchange whose `redirect_uri` differs from the
 * authorization request's is rejected. So the deployment finishing the
 * exchange claims production's base URL, though it is not production.
 *
 * `null` when this deployment IS production: nothing to rewrite.
 */
export function proxiedBaseURL(opts: {
  basePath: string
  currentURL: string
  productionURL: string
}): string | null {
  const productionOrigin = getOrigin(opts.productionURL)
  const currentOrigin = getOrigin(opts.currentURL)

  if (!productionOrigin || productionOrigin === currentOrigin) return null

  return `${productionOrigin}${opts.basePath}`
}

type RequestLike = {
  request?: Request
  headers?: Headers
}

/**
 * The origin this request arrived on, when it is one of `trusted`; otherwise
 * `fallback`.
 *
 * One deployment can serve several domains, and the proxy has to know which
 * one started a flow: that origin is wrapped into `state`, and the callback is
 * later forwarded back to it. The origin is read from the request URL, then
 * `x-forwarded-host` / `host`.
 *
 * **Exact membership only.** A header is caller-controlled, so it may only
 * select an origin already trusted. Anything else, including a host matching a
 * wildcard pattern, answers `fallback`. With no `trusted` list the request is
 * not read at all.
 */
export function resolveRequestOrigin(
  ctx: RequestLike,
  trusted: readonly string[] | undefined,
  fallback: string | null,
): string | null {
  if (!trusted?.length) return fallback

  for (const candidate of requestOriginCandidates(ctx)) {
    if (trusted.includes(candidate)) return candidate
  }
  return fallback
}

function requestOriginCandidates(ctx: RequestLike): string[] {
  const candidates: string[] = []

  const fromUrl = ctx.request?.url ? getOrigin(ctx.request.url) : null
  if (fromUrl) candidates.push(fromUrl)

  const headers = ctx.headers ?? ctx.request?.headers
  const host =
    headers?.get('x-forwarded-host')?.split(',')[0]?.trim() ??
    headers?.get('host')?.trim()
  if (host) {
    const proto =
      headers?.get('x-forwarded-proto')?.split(',')[0]?.trim() ?? 'https'
    const fromHeader = getOrigin(`${proto}://${host}`)
    if (fromHeader) candidates.push(fromHeader)
  }

  return candidates
}

/**
 * The paths that START an OAuth flow, and so need both rewrites: production's
 * base URL going out, and this deployment's origin wrapped into `state` coming
 * back. Better Auth builds `redirect_uri` from `ctx.context.baseURL` for both,
 * and both return `{ url, redirect }`. genericOAuth providers sign in through
 * `/sign-in/social` too.
 *
 * The before- and after-hooks share this matcher because they are two halves
 * of one decision: a `redirect_uri` rewritten on the way out whose state is not
 * wrapped never finds its way home.
 */
const isInitiation = (ctx: { path?: string }) =>
  ctx.path === '/sign-in/social' || ctx.path === '/link-social'

/**
 * Every provider callback, social and genericOAuth alike. Exact, so other
 * callbacks (`/sso/callback/...`, whose `redirect_uri` was never rewritten) are
 * left alone.
 */
const isCallback = (ctx: { path?: string }) => ctx.path === '/callback/:id'

type HookContext = RequestLike & {
  context: {
    baseURL: string
    options: { basePath?: string }
    [key: string]: unknown
  }
}

/**
 * Production-forwarding OAuth proxy for Better Auth.
 *
 * Production only 302s the provider's callback back to the deployment that
 * started the flow; that deployment then does its own token exchange against
 * its own database. `state` carries only the original state, the originating
 * origin and an issued-at time.
 *
 * Install it on production and on every preview / dev deployment.
 */
export function oAuthForwardProxy(
  opts: OAuthForwardProxyOptions = {},
): BetterAuthPlugin {
  const maxAge = opts.maxAge ?? DEFAULT_MAX_AGE

  const productionOriginOf = (ctx: HookContext) =>
    getOrigin(
      opts.productionURL ?? readEnv('BETTER_AUTH_URL') ?? ctx.context.baseURL,
    )

  /**
   * The origin that is handling this request, resolved per request: an exact
   * `trustedRequestOrigins` match, then `currentURL`, then the `baseURL` Better
   * Auth resolved for this request. Call it before `baseURL` is rewritten.
   */
  const currentOriginOf = (ctx: HookContext) =>
    resolveRequestOrigin(ctx, opts.trustedRequestOrigins, null) ??
    (opts.currentURL ? getOrigin(opts.currentURL) : null) ??
    getOrigin(ctx.context.baseURL)

  /**
   * Resolve both origins once per initiation, before the rewrite, and keep
   * them for the after-hook, which runs when `baseURL` already says production.
   */
  const initiationOrigins = (ctx: HookContext) => {
    const stored = {
      current: ctx.context[CURRENT_ORIGIN_KEY],
      production: ctx.context[PRODUCTION_ORIGIN_KEY],
    }
    if (typeof stored.current === 'string') {
      return {
        current: stored.current,
        production:
          typeof stored.production === 'string' ? stored.production : null,
      }
    }

    const current = currentOriginOf(ctx) ?? ''
    const production = productionOriginOf(ctx)
    ctx.context[CURRENT_ORIGIN_KEY] = current
    ctx.context[PRODUCTION_ORIGIN_KEY] = production ?? ''
    return { current, production }
  }

  const basePathOf = (ctx: HookContext) =>
    ctx.context.options.basePath ?? '/api/auth'

  return {
    id: 'oauth-forward-proxy',
    hooks: {
      before: [
        {
          // Initiation, outbound: point `redirect_uri` at production.
          matcher: isInitiation,
          handler: createAuthMiddleware(async (ctx) => {
            const { current, production } = initiationOrigins(ctx)
            if (!production) return

            if (production === current) {
              warnIfMisconfigured(ctx, production)
              return
            }

            ctx.context.baseURL = `${production}${basePathOf(ctx)}`
          }),
        },
        {
          // The inbound half. It runs on EVERY deployment: production forwards
          // a wrapped callback onward, and the deployment it forwards to has
          // to claim production's base URL for the token exchange.
          matcher: isCallback,
          handler: createAuthMiddleware(async (ctx) => {
            const basePath = basePathOf(ctx)
            const productionOrigin = productionOriginOf(ctx)
            // The origin this callback arrived on. A callback relayed to a
            // second domain this deployment serves must compare against that
            // domain, or it would read as "not home yet" and loop.
            const currentURL = currentOriginOf(ctx) ?? ctx.context.baseURL

            const target = await resolveProxyForwardTarget({
              basePath,
              currentURL,
              params: ctx.params,
              path: ctx.path,
              query: {
                ...(isRecord(ctx.query) ? ctx.query : {}),
                ...(isRecord(ctx.body) ? ctx.body : {}),
              },
              secret: opts.secret ?? ctx.context.secretConfig,
              maxAge,
              allowForwardTo:
                opts.allowForwardTo ??
                ((origin) => ctx.context.isTrustedOrigin(origin)),
            })

            if (target?.type === 'forward') throw ctx.redirect(target.url)

            if (target?.type === 'refused') {
              ctx.context.logger.warn(
                `[oauth-forward-proxy] Refused to forward an OAuth callback to ${target.origin}: ${
                  target.reason === 'expired'
                    ? `the state is older than maxAge (${maxAge}s)`
                    : 'the origin is not allowed (add it to trustedOrigins on this deployment, or pass allowForwardTo)'
                }.`,
              )
              throw ctx.redirect(
                addErrorToURL(getAppErrorURL(ctx), FORWARD_REFUSED_ERROR),
              )
            }

            if (!productionOrigin) return

            const baseURL = proxiedBaseURL({
              basePath,
              currentURL,
              productionURL: productionOrigin,
            })

            if (baseURL) ctx.context.baseURL = baseURL
          }),
        },
      ],
      after: [
        {
          // Initiation, inbound: wrap this deployment's origin into `state`.
          matcher: isInitiation,
          handler: createAuthMiddleware(async (ctx) => {
            const { current, production } = initiationOrigins(ctx)
            if (!production || !current || production === current) return

            const signInResponse = getSignInResponse(ctx.context.returned)
            if (!signInResponse?.url) return

            const url =
              signInResponse.url instanceof URL
                ? signInResponse.url
                : new URL(signInResponse.url)

            const redirectUri = url.searchParams.get('redirect_uri')
            if (redirectUri) {
              url.searchParams.set(
                'redirect_uri',
                replaceOrigin(redirectUri, current, production),
              )
            }

            const originalState = url.searchParams.get('state')
            if (!originalState) return

            let wrapped: string
            try {
              const envelope: Envelope = {
                s: originalState,
                // The ORIGIN, not the full URL: the inbound half only reads
                // the origin, and every byte here is multiplied by encryption
                // into the `state` parameter, whose length is the reason this
                // plugin exists.
                o: current,
                t: Math.floor(Date.now() / 1000),
              }
              wrapped = await symmetricEncrypt({
                key: await deriveProxyKey(
                  opts.secret ?? ctx.context.secretConfig,
                ),
                data: JSON.stringify(envelope),
              })
            } catch (e) {
              ctx.context.logger.error(
                '[oauth-forward-proxy] Failed to wrap the OAuth state:',
                e,
              )
              throw ctx.redirect(
                addErrorToURL(
                  getInitiationErrorURL(ctx),
                  STATE_WRAP_FAILED_ERROR,
                ),
              )
            }

            url.searchParams.set('state', wrapped)

            ctx.context.returned = {
              ...signInResponse,
              url: url.toString(),
            }

            if (signInResponse.redirect !== false) {
              ctx.setHeader('Location', url.toString())
            }
          }),
        },
      ],
    },
  } satisfies BetterAuthPlugin
}

/**
 * The setup the official plugin documents (every preview's `BETTER_AUTH_URL`
 * pointing at production) makes a preview resolve as production here, so it
 * never proxies and production later receives a state only the preview
 * stored. This package never trusts a request's host through a
 * `trustedOrigins` pattern, so say what to set instead. Diagnostic only.
 */
function warnIfMisconfigured(
  ctx: HookContext & {
    context: {
      isTrustedOrigin: (url: string) => boolean
      logger: { warn: (message: string) => void }
    }
  },
  production: string,
) {
  const requestOrigin = requestOriginCandidates(ctx)[0]
  if (
    requestOrigin &&
    requestOrigin !== production &&
    ctx.context.isTrustedOrigin(requestOrigin)
  ) {
    ctx.context.logger.warn(
      `[oauth-forward-proxy] A sign-in arrived on ${requestOrigin}, but this deployment resolves as production (${production}), so it will not be proxied. Set currentURL on this deployment (or point its BETTER_AUTH_URL at itself and pass productionURL explicitly).`,
    )
  }
}

export { oAuthForwardProxy as oAuthProxy }
