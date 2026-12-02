/**
 * The hooks run directly against a hand-built context, with Better Auth's real
 * `symmetricEncrypt` / `symmetricDecrypt` and the real key derivation: nothing
 * is mocked but the logger. `test/flow.test.ts` covers the same paths through
 * real `betterAuth()` instances.
 */
import { afterEach, beforeEach, describe, expect, it, mock } from 'bun:test'
import { hkdfSync } from 'node:crypto'
import type { BetterAuthPlugin } from 'better-auth'
import {
  type SecretConfig,
  symmetricDecrypt,
  symmetricEncrypt,
} from 'better-auth/crypto'
import {
  oAuthForwardProxy,
  oAuthProxy,
  resolveProxyForwardTarget,
  resolveRequestOrigin,
} from './index.js'

const PRODUCTION = 'https://prod.example.com'
const PREVIEW = 'https://preview.example.com'
const ALT = 'https://alt.example.com'
const LOCAL = 'http://localhost:3000'
const SECRET = 'shared-proxy-secret'
const PROVIDER_STATE = 'aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9d' // 43 chars, as Better Auth generates

/** The documented derivation, written independently of the implementation. */
const proxyKey = (secret: string) =>
  Buffer.from(
    hkdfSync(
      'sha256',
      secret,
      'better-auth-oauth-forward-proxy',
      'forward-state:v1',
      32,
    ),
  ).toString('hex')

const seal = (
  envelope: { s: string; o: string; t: number },
  secret = SECRET,
) => symmetricEncrypt({ key: proxyKey(secret), data: JSON.stringify(envelope) })

const nowSeconds = () => Math.floor(Date.now() / 1000)

/** Minimal glob matching, enough for `trustedOrigins` patterns in these tests. */
const matchesPattern = (url: string, pattern: string) => {
  const origin = new URL(url).origin
  if (!pattern.includes('*')) return origin === pattern
  const re = new RegExp(
    `^${pattern.split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^.]*')}$`,
  )
  return re.test(origin)
}

type TestContext = {
  path?: string
  params?: Record<string, string | undefined>
  query?: Record<string, unknown>
  body?: Record<string, unknown>
  headers?: Headers
  request?: Request
  context: {
    baseURL: string
    options: { basePath?: string; onAPIError?: { errorURL?: string } }
    secretConfig: string | SecretConfig
    trustedOrigins: string[]
    isTrustedOrigin: (url: string) => boolean
    returned?: unknown
    logger: {
      warn: ReturnType<typeof mock>
      error: ReturnType<typeof mock>
    }
    [key: string]: unknown
  }
}

function createContext(opts: {
  path: string
  baseURL: string
  trusted?: string[]
  secretConfig?: string | SecretConfig
  host?: string
  params?: Record<string, string | undefined>
  query?: Record<string, unknown>
  body?: Record<string, unknown>
  returned?: unknown
  onAPIErrorURL?: string
}): TestContext {
  return {
    path: opts.path,
    params: opts.params,
    query: opts.query,
    body: opts.body,
    headers: opts.host ? new Headers({ host: opts.host }) : undefined,
    context: {
      baseURL: `${opts.baseURL}/api/auth`,
      options: {
        basePath: '/api/auth',
        ...(opts.onAPIErrorURL && {
          onAPIError: { errorURL: opts.onAPIErrorURL },
        }),
      },
      secretConfig: opts.secretConfig ?? 'auth-secret',
      trustedOrigins: opts.trusted ?? [],
      isTrustedOrigin(url: string) {
        return this.trustedOrigins.some((p) => matchesPattern(url, p))
      },
      returned: opts.returned,
      logger: { warn: mock(() => {}), error: mock(() => {}) },
    },
  }
}

type Handler = (ctx: TestContext) => Promise<unknown>
const hooks = (plugin: BetterAuthPlugin) => ({
  initiationBefore: plugin.hooks!.before![0]!.handler as unknown as Handler,
  callbackBefore: plugin.hooks!.before![1]!.handler as unknown as Handler,
  initiationAfter: plugin.hooks!.after![0]!.handler as unknown as Handler,
  initiationMatcher: plugin.hooks!.before![0]!.matcher as (ctx: {
    path?: string
  }) => boolean,
  callbackMatcher: plugin.hooks!.before![1]!.matcher as (ctx: {
    path?: string
  }) => boolean,
})

/** The redirect a hook threw, or null when it returned normally. */
async function redirectOf(run: Promise<unknown>): Promise<string | null> {
  try {
    await run
    return null
  } catch (e) {
    const headers = (e as { headers?: Headers | Record<string, string> })
      .headers
    const location =
      headers instanceof Headers
        ? headers.get('location')
        : (headers?.location ?? headers?.Location)
    if (!location) throw e
    return location
  }
}

const authorizeURL = (redirectOrigin: string, state = PROVIDER_STATE) =>
  `https://provider.example.com/oauth/authorize?client_id=123&redirect_uri=${encodeURIComponent(
    `${redirectOrigin}/api/auth/callback/github`,
  )}&state=${state}`

/** Run both initiation hooks on `plugin`; returns the context afterwards. */
async function initiate(
  plugin: BetterAuthPlugin,
  opts: Parameters<typeof createContext>[0] & { origin: string },
) {
  const ctx = createContext(opts)
  await hooks(plugin).initiationBefore(ctx)
  ctx.context.returned ??= {
    url: authorizeURL(new URL(ctx.context.baseURL).origin),
    redirect: true,
  }
  await hooks(plugin).initiationAfter(ctx)
  return ctx
}

const returnedURL = (ctx: TestContext) =>
  new URL((ctx.context.returned as { url: string }).url)

const wrappedStateOf = (ctx: TestContext) =>
  returnedURL(ctx).searchParams.get('state')!

/** Start a flow on a preview at `origin` and return the wrapped state. */
async function wrapOn(origin: string, secret: string | SecretConfig = SECRET) {
  const plugin = oAuthForwardProxy({
    productionURL: PRODUCTION,
    currentURL: origin,
    secret,
  })
  const ctx = await initiate(plugin, {
    path: '/sign-in/social',
    baseURL: origin,
    origin,
  })
  return wrappedStateOf(ctx)
}

const productionCallback = (
  state: string,
  overrides: Partial<Parameters<typeof createContext>[0]> = {},
) =>
  createContext({
    path: '/callback/:id',
    params: { id: 'github' },
    baseURL: PRODUCTION,
    trusted: [PRODUCTION, PREVIEW, LOCAL],
    query: { code: 'auth_code', state },
    ...overrides,
  })

const productionPlugin = (
  extra: Partial<Parameters<typeof oAuthForwardProxy>[0]> = {},
) =>
  oAuthForwardProxy({
    productionURL: PRODUCTION,
    currentURL: PRODUCTION,
    secret: SECRET,
    ...extra,
  })

let savedBetterAuthURL: string | undefined
beforeEach(() => {
  savedBetterAuthURL = process.env.BETTER_AUTH_URL
  delete process.env.BETTER_AUTH_URL
})
afterEach(() => {
  if (savedBetterAuthURL === undefined) delete process.env.BETTER_AUTH_URL
  else process.env.BETTER_AUTH_URL = savedBetterAuthURL
})

describe('matchers', () => {
  const plugin = oAuthForwardProxy({ productionURL: PRODUCTION })
  const { initiationMatcher, callbackMatcher } = hooks(plugin)

  // Both halves or neither: a rewritten `redirect_uri` whose state is left
  // unwrapped never finds its way home.
  it('treats account linking as an initiation, like sign-in', () => {
    expect(initiationMatcher({ path: '/sign-in/social' })).toBe(true)
    expect(initiationMatcher({ path: '/link-social' })).toBe(true)
    expect(plugin.hooks!.after![0]!.matcher({ path: '/link-social' } as never)).toBe(
      true,
    )
  })

  it('matches only the provider callback route', () => {
    expect(callbackMatcher({ path: '/callback/:id' })).toBe(true)
    expect(callbackMatcher({ path: '/sso/callback/:providerId' })).toBe(false)
    // genericOAuth has no callback route of its own on 1.7.
    expect(callbackMatcher({ path: '/oauth2/callback/:providerId' })).toBe(
      false,
    )
    expect(initiationMatcher({ path: '/sign-in/oauth2' })).toBe(false)
  })

  it('exports oAuthProxy as an alias', () => {
    expect(oAuthProxy).toBe(oAuthForwardProxy)
    expect(oAuthForwardProxy().id).toBe('oauth-forward-proxy')
  })
})

describe('initiation on a non-production deployment', () => {
  it('points baseURL at production, keeping the base path', async () => {
    const plugin = oAuthForwardProxy({
      productionURL: `${PRODUCTION}/some/path`,
      currentURL: LOCAL,
      secret: SECRET,
    })
    const ctx = createContext({ path: '/sign-in/social', baseURL: LOCAL })

    await hooks(plugin).initiationBefore(ctx)

    expect(ctx.context.baseURL).toBe(`${PRODUCTION}/api/auth`)
  })

  it('wraps the state with the originating origin and rewrites redirect_uri', async () => {
    const plugin = oAuthForwardProxy({
      productionURL: PRODUCTION,
      currentURL: `${LOCAL}/dev/path`,
      secret: SECRET,
    })
    const ctx = createContext({ path: '/sign-in/social', baseURL: LOCAL })
    await hooks(plugin).initiationBefore(ctx)
    // A provider URL built before the rewrite still names this deployment.
    ctx.context.returned = { url: authorizeURL(LOCAL), redirect: true }
    const before = Math.floor(Date.now() / 1000)

    await hooks(plugin).initiationAfter(ctx)

    const url = returnedURL(ctx)
    expect(url.searchParams.get('redirect_uri')).toBe(
      `${PRODUCTION}/api/auth/callback/github`,
    )
    const envelope = JSON.parse(
      await symmetricDecrypt({
        key: proxyKey(SECRET),
        data: url.searchParams.get('state')!,
      }),
    )
    expect(envelope).toEqual({
      s: PROVIDER_STATE,
      o: LOCAL,
      t: expect.any(Number),
    })
    expect(envelope.t).toBeGreaterThanOrEqual(before)
    expect(envelope.t).toBeLessThanOrEqual(nowSeconds())
  })

  it('keeps state within its own 500-character budget', async () => {
    // A 70-character preview origin.
    const origin = `https://${'myapp-git-a-long-feature-branch-name-myteam'.padEnd(51, 'x')}.vercel.app`
    expect(origin).toHaveLength(70)

    const state = await wrapOn(origin)

    expect(encodeURIComponent(state).length).toBeLessThan(500)
  })

  it('never encrypts with the raw secret', async () => {
    const state = await wrapOn(LOCAL)

    await expect(
      symmetricDecrypt({ key: SECRET, data: state }),
    ).rejects.toThrow()
  })

  it('sets Location unless the caller asked for no redirect', async () => {
    const plugin = oAuthForwardProxy({
      productionURL: PRODUCTION,
      currentURL: LOCAL,
      secret: SECRET,
    })
    const ctx = createContext({ path: '/sign-in/social', baseURL: LOCAL })
    await hooks(plugin).initiationBefore(ctx)
    ctx.context.returned = { url: authorizeURL(LOCAL), redirect: false }

    await hooks(plugin).initiationAfter(ctx)

    expect(ctx.context.returned).toEqual({
      url: expect.any(String),
      redirect: false,
    })
    expect(wrappedStateOf(ctx)).not.toBe(PROVIDER_STATE)
  })

  it('reads the origin it captured before the rewrite, even after another plugin replaced ctx.context', async () => {
    const plugin = oAuthForwardProxy({ productionURL: PRODUCTION, secret: SECRET })
    // No currentURL: the origin comes from the baseURL Better Auth resolved.
    const ctx = createContext({ path: '/sign-in/social', baseURL: PREVIEW })
    await hooks(plugin).initiationBefore(ctx)

    // What Better Auth does when another before-hook returns a context update.
    ctx.context = { ...ctx.context }
    ctx.context.returned = { url: authorizeURL(PREVIEW), redirect: true }
    await hooks(plugin).initiationAfter(ctx)

    const envelope = JSON.parse(
      await symmetricDecrypt({
        key: proxyKey(SECRET),
        data: wrappedStateOf(ctx),
      }),
    )
    expect(envelope.o).toBe(PREVIEW)
  })

  it('sends a wrap failure to the error callback, keeping what it carries', async () => {
    const LINK = 'https://example.org/item?id=1&ref=abc'
    const errorCallbackURL = `${LOCAL}/import?url=${encodeURIComponent(LINK)}`
    // A config whose current version has no key cannot encrypt.
    const broken: SecretConfig = { keys: new Map([[1, 'a']]), currentVersion: 2 }
    const plugin = oAuthForwardProxy({
      productionURL: PRODUCTION,
      currentURL: LOCAL,
      secret: broken,
    })
    const ctx = createContext({
      path: '/sign-in/social',
      baseURL: LOCAL,
      body: { provider: 'github', callbackURL: `${LOCAL}/done`, errorCallbackURL },
    })
    await hooks(plugin).initiationBefore(ctx)
    ctx.context.returned = { url: authorizeURL(LOCAL), redirect: true }

    const target = new URL(
      (await redirectOf(hooks(plugin).initiationAfter(ctx)))!,
    )

    expect(target.origin + target.pathname).toBe(`${LOCAL}/import`)
    expect(target.searchParams.get('url')).toBe(LINK)
    expect(target.searchParams.get('error')).toBe('oauth_proxy_state_wrap_failed')
    expect(ctx.context.logger.error).toHaveBeenCalledTimes(1)
  })

  it('leaves a callbackURL carrying its own encoded URL untouched', async () => {
    const LINK = 'https://example.org/item?id=1&ref=abc'
    const body = {
      provider: 'github',
      callbackURL: `${LOCAL}/onboarding?import=${encodeURIComponent(LINK)}`,
    }
    const plugin = oAuthForwardProxy({
      productionURL: PRODUCTION,
      currentURL: LOCAL,
      secret: SECRET,
    })
    const ctx = await initiate(plugin, {
      path: '/sign-in/social',
      baseURL: LOCAL,
      origin: LOCAL,
      body: { ...body },
    })

    expect(ctx.body).toEqual(body)
    const envelope = JSON.parse(
      await symmetricDecrypt({
        key: proxyKey(SECRET),
        data: wrappedStateOf(ctx),
      }),
    )
    // Only the origin is wrapped, never the callback.
    expect(JSON.stringify(envelope)).not.toContain('import')
  })
})

describe('initiation on production', () => {
  it('neither rewrites baseURL nor wraps state', async () => {
    const plugin = productionPlugin()
    const ctx = await initiate(plugin, {
      path: '/sign-in/social',
      baseURL: PRODUCTION,
      origin: PRODUCTION,
      returned: { url: authorizeURL(PRODUCTION) },
    })

    expect(ctx.context.baseURL).toBe(`${PRODUCTION}/api/auth`)
    expect(ctx.context.returned).toEqual({ url: authorizeURL(PRODUCTION) })
  })
})

describe('resolving currentURL and productionURL', () => {
  it('defaults productionURL to BETTER_AUTH_URL', async () => {
    process.env.BETTER_AUTH_URL = PRODUCTION
    const plugin = oAuthForwardProxy({ currentURL: PREVIEW, secret: SECRET })
    const ctx = createContext({ path: '/sign-in/social', baseURL: PREVIEW })

    await hooks(plugin).initiationBefore(ctx)

    expect(ctx.context.baseURL).toBe(`${PRODUCTION}/api/auth`)
  })

  it('with no productionURL anywhere, treats this deployment as production', async () => {
    const plugin = oAuthForwardProxy({ secret: SECRET })
    const ctx = await initiate(plugin, {
      path: '/sign-in/social',
      baseURL: PREVIEW,
      origin: PREVIEW,
      returned: { url: authorizeURL(PREVIEW) },
    })

    expect(ctx.context.baseURL).toBe(`${PREVIEW}/api/auth`)
    expect(ctx.context.returned).toEqual({ url: authorizeURL(PREVIEW) })
  })

  it('proxies when currentURL is set, even though baseURL says production', async () => {
    const plugin = oAuthForwardProxy({
      productionURL: PRODUCTION,
      currentURL: PREVIEW,
      secret: SECRET,
    })
    const ctx = await initiate(plugin, {
      path: '/sign-in/social',
      baseURL: PRODUCTION,
      origin: PREVIEW,
      returned: { url: authorizeURL(PRODUCTION) },
    })

    const envelope = JSON.parse(
      await symmetricDecrypt({
        key: proxyKey(SECRET),
        data: wrappedStateOf(ctx),
      }),
    )
    expect(envelope.o).toBe(PREVIEW)
  })

  it('never trusts a request host through a trustedOrigins pattern, and says what to set', async () => {
    // The official plugin's setup: BETTER_AUTH_URL = production on a preview.
    const host = 'myapp-git-feature-myteam.vercel.app'
    const plugin = oAuthForwardProxy({
      productionURL: PRODUCTION,
      secret: SECRET,
    })
    const ctx = await initiate(plugin, {
      path: '/sign-in/social',
      baseURL: PRODUCTION,
      origin: PRODUCTION,
      host,
      trusted: [PRODUCTION, 'https://myapp-git-*-myteam.vercel.app'],
      returned: { url: authorizeURL(PRODUCTION) },
    })

    expect(ctx.context.returned).toEqual({ url: authorizeURL(PRODUCTION) })
    expect(ctx.context.logger.warn).toHaveBeenCalledTimes(1)
    expect(String(ctx.context.logger.warn.mock.calls[0]![0])).toContain(
      'Set currentURL on this deployment',
    )
  })

  it('stays silent on production itself', async () => {
    const plugin = oAuthForwardProxy({ productionURL: PRODUCTION, secret: SECRET })
    const ctx = await initiate(plugin, {
      path: '/sign-in/social',
      baseURL: PRODUCTION,
      origin: PRODUCTION,
      host: 'prod.example.com',
      trusted: [PRODUCTION, PREVIEW],
      returned: { url: authorizeURL(PRODUCTION) },
    })

    expect(ctx.context.logger.warn).not.toHaveBeenCalled()
  })

  it('works without a global process', async () => {
    const saved = globalThis.process
    // @ts-expect-error simulating a runtime with no `process`
    globalThis.process = undefined
    try {
      const plugin = oAuthForwardProxy({
        productionURL: PRODUCTION,
        currentURL: LOCAL,
        secret: SECRET,
      })
      const ctx = createContext({ path: '/sign-in/social', baseURL: LOCAL })
      await hooks(plugin).initiationBefore(ctx)
      expect(ctx.context.baseURL).toBe(`${PRODUCTION}/api/auth`)

      const fallback = oAuthForwardProxy({ secret: SECRET })
      const own = createContext({ path: '/sign-in/social', baseURL: LOCAL })
      await hooks(fallback).initiationBefore(own)
      expect(own.context.baseURL).toBe(`${LOCAL}/api/auth`)
    } finally {
      globalThis.process = saved
    }
  })
})

describe('callback on production', () => {
  it('forwards a wrapped callback to the deployment that started it', async () => {
    const state = await wrapOn(LOCAL)
    const ctx = productionCallback(state, {
      query: { code: 'auth_code', ignored: 123, state },
    })

    const target = await redirectOf(hooks(productionPlugin()).callbackBefore(ctx))

    expect(target).toBe(
      `${LOCAL}/api/auth/callback/github?code=auth_code&state=${PROVIDER_STATE}`,
    )
  })

  it('forwards a provider error with the error intact', async () => {
    const state = await wrapOn(PREVIEW)
    const ctx = productionCallback(state, {
      query: {
        error: 'access_denied',
        error_description: 'The user said no',
        state,
      },
    })

    const target = new URL(
      (await redirectOf(hooks(productionPlugin()).callbackBefore(ctx)))!,
    )

    expect(target.origin + target.pathname).toBe(
      `${PREVIEW}/api/auth/callback/github`,
    )
    expect(target.searchParams.get('error')).toBe('access_denied')
    expect(target.searchParams.get('error_description')).toBe(
      'The user said no',
    )
    expect(target.searchParams.get('state')).toBe(PROVIDER_STATE)
  })

  it('forwards form_post parameters from the body as query parameters', async () => {
    const state = await wrapOn(PREVIEW)
    const ctx = productionCallback(state, {
      query: {},
      body: { code: 'posted_code', state, user: '{"name":"Ada"}' },
    })

    const target = new URL(
      (await redirectOf(hooks(productionPlugin()).callbackBefore(ctx)))!,
    )

    expect(target.searchParams.get('code')).toBe('posted_code')
    expect(target.searchParams.get('user')).toBe('{"name":"Ada"}')
    expect(target.searchParams.get('state')).toBe(PROVIDER_STATE)
  })

  // Silently, and on purpose: an ordinary unwrapped callback is the common
  // case, so a log line would fire on every sign-in production serves.
  it('falls through silently when the state does not decrypt', async () => {
    const ctx = productionCallback('not-a-wrapped-state')

    const target = await redirectOf(hooks(productionPlugin()).callbackBefore(ctx))

    expect(target).toBeNull()
    expect(ctx.context.logger.warn).not.toHaveBeenCalled()
    expect(ctx.context.baseURL).toBe(`${PRODUCTION}/api/auth`)
  })

  it('falls through silently when the deployments disagree on the secret', async () => {
    const state = await wrapOn(PREVIEW, 'a-different-secret')
    const ctx = productionCallback(state)

    expect(
      await redirectOf(hooks(productionPlugin()).callbackBefore(ctx)),
    ).toBeNull()
    expect(ctx.context.logger.warn).not.toHaveBeenCalled()
  })

  it('does not forward a state that names this deployment', async () => {
    const state = await seal({ s: PROVIDER_STATE, o: PRODUCTION, t: nowSeconds() })
    const ctx = productionCallback(state)

    expect(
      await redirectOf(hooks(productionPlugin()).callbackBefore(ctx)),
    ).toBeNull()
  })

  describe('refusals', () => {
    it('refuses an expired state with a named error and one warn', async () => {
      const state = await seal({
        s: PROVIDER_STATE,
        o: PREVIEW,
        t: nowSeconds() - 601,
      })
      const ctx = productionCallback(state)

      const target = new URL(
        (await redirectOf(hooks(productionPlugin()).callbackBefore(ctx)))!,
      )

      expect(target.origin + target.pathname).toBe(`${PRODUCTION}/api/auth/error`)
      expect(target.searchParams.get('error')).toBe('oauth_proxy_forward_refused')
      expect(ctx.context.logger.warn).toHaveBeenCalledTimes(1)
      expect(String(ctx.context.logger.warn.mock.calls[0]![0])).toContain(
        'older than maxAge',
      )
    })

    it('refuses a state dated in the future', async () => {
      const state = await seal({
        s: PROVIDER_STATE,
        o: PREVIEW,
        t: nowSeconds() + 60,
      })

      const target = await redirectOf(
        hooks(productionPlugin()).callbackBefore(productionCallback(state)),
      )

      expect(new URL(target!).searchParams.get('error')).toBe(
        'oauth_proxy_forward_refused',
      )
    })

    it('honours a custom maxAge', async () => {
      const state = await seal({
        s: PROVIDER_STATE,
        o: PREVIEW,
        t: nowSeconds() - 120,
      })

      const target = await redirectOf(
        hooks(productionPlugin({ maxAge: 60 })).callbackBefore(
          productionCallback(state),
        ),
      )

      expect(new URL(target!).searchParams.get('error')).toBe(
        'oauth_proxy_forward_refused',
      )
    })

    it('refuses an origin production does not trust, using its onAPIError URL', async () => {
      const state = await wrapOn('https://attacker.example.net')
      const ctx = productionCallback(state, {
        onAPIErrorURL: `${PRODUCTION}/auth-error`,
      })

      const target = new URL(
        (await redirectOf(hooks(productionPlugin()).callbackBefore(ctx)))!,
      )

      expect(target.origin + target.pathname).toBe(`${PRODUCTION}/auth-error`)
      expect(target.searchParams.get('error')).toBe('oauth_proxy_forward_refused')
      expect(ctx.context.logger.warn).toHaveBeenCalledTimes(1)
      expect(String(ctx.context.logger.warn.mock.calls[0]![0])).toContain(
        'https://attacker.example.net',
      )
    })

    it('never takes the refusal URL from the request body', async () => {
      const state = await wrapOn('https://attacker.example.net')
      const ctx = productionCallback(state, {
        body: {
          errorCallbackURL: 'https://phish.example.net',
          callbackURL: 'https://phish.example.net',
        },
      })

      const target = await redirectOf(
        hooks(productionPlugin()).callbackBefore(ctx),
      )

      expect(new URL(target!).origin).toBe(PRODUCTION)
    })
  })

  describe('allowForwardTo', () => {
    it('forwards to a trusted pattern match by default', async () => {
      const origin = 'https://myapp-git-feature-myteam.vercel.app'
      const state = await wrapOn(origin)
      const ctx = productionCallback(state, {
        trusted: [PRODUCTION, 'https://myapp-git-*-myteam.vercel.app'],
      })

      const target = await redirectOf(
        hooks(productionPlugin()).callbackBefore(ctx),
      )

      expect(new URL(target!).origin).toBe(origin)
    })

    it('is replaced, not combined, by a custom predicate', async () => {
      const state = await wrapOn(ALT)
      const untrusted = productionCallback(state, { trusted: [PRODUCTION] })
      const allowAlt = productionPlugin({
        allowForwardTo: (origin) => origin === ALT,
      })
      expect(
        new URL(
          (await redirectOf(hooks(allowAlt).callbackBefore(untrusted)))!,
        ).origin,
      ).toBe(ALT)

      const trusted = productionCallback(state, { trusted: [PRODUCTION, ALT] })
      const denyAll = productionPlugin({ allowForwardTo: () => false })
      expect(
        new URL((await redirectOf(hooks(denyAll).callbackBefore(trusted)))!)
          .searchParams.get('error'),
      ).toBe('oauth_proxy_forward_refused')
    })
  })

  describe('secret rotation', () => {
    it('keeps forwarding when a dedicated proxy secret rotates', async () => {
      const v1: SecretConfig = { keys: new Map([[1, 'proxy-v1']]), currentVersion: 1 }
      const v2: SecretConfig = {
        keys: new Map([
          [2, 'proxy-v2'],
          [1, 'proxy-v1'],
        ]),
        currentVersion: 2,
      }
      const state = await wrapOn(PREVIEW, v1)
      expect(decodeURIComponent(state).startsWith('$ba$1$')).toBe(true)

      const target = await redirectOf(
        hooks(productionPlugin({ secret: v2 })).callbackBefore(
          productionCallback(state),
        ),
      )

      expect(new URL(target!).origin).toBe(PREVIEW)
    })

    it('keeps forwarding when the default auth secret rotates', async () => {
      const v1: SecretConfig = { keys: new Map([[1, 'auth-v1']]), currentVersion: 1 }
      const v2: SecretConfig = {
        keys: new Map([
          [2, 'auth-v2'],
          [1, 'auth-v1'],
        ]),
        currentVersion: 2,
      }
      // No dedicated secret: both sides fall back to their auth secretConfig.
      const preview = oAuthForwardProxy({
        productionURL: PRODUCTION,
        currentURL: PREVIEW,
      })
      const started = await initiate(preview, {
        path: '/sign-in/social',
        baseURL: PREVIEW,
        origin: PREVIEW,
        secretConfig: v1,
      })
      const state = wrappedStateOf(started)

      const production = oAuthForwardProxy({
        productionURL: PRODUCTION,
        currentURL: PRODUCTION,
      })
      const target = await redirectOf(
        hooks(production).callbackBefore(
          productionCallback(state, { secretConfig: v2 }),
        ),
      )

      expect(new URL(target!).origin).toBe(PREVIEW)
    })
  })
})

describe('callback on the originating deployment', () => {
  it('claims production’s base URL for the token exchange', async () => {
    const plugin = oAuthForwardProxy({
      productionURL: PRODUCTION,
      currentURL: LOCAL,
      secret: SECRET,
    })
    const ctx = createContext({
      path: '/callback/:id',
      params: { id: 'github' },
      baseURL: LOCAL,
      query: { code: 'auth_code', state: PROVIDER_STATE },
    })

    expect(await redirectOf(hooks(plugin).callbackBefore(ctx))).toBeNull()
    expect(ctx.context.baseURL).toBe(`${PRODUCTION}/api/auth`)
  })

  it('does not forward a still-wrapped state to itself', async () => {
    const state = await wrapOn(LOCAL)
    const plugin = oAuthForwardProxy({
      productionURL: PRODUCTION,
      currentURL: LOCAL,
      secret: SECRET,
    })
    const ctx = createContext({
      path: '/callback/:id',
      params: { id: 'github' },
      baseURL: LOCAL,
      trusted: [LOCAL],
      query: { code: 'auth_code', state },
    })

    expect(await redirectOf(hooks(plugin).callbackBefore(ctx))).toBeNull()
  })
})

describe('a deployment serving several origins (trustedRequestOrigins)', () => {
  const plugin = () =>
    oAuthForwardProxy({
      productionURL: PRODUCTION,
      currentURL: PRODUCTION,
      secret: SECRET,
      trustedRequestOrigins: [ALT],
    })

  it('wraps state with the trusted origin the sign-in started on', async () => {
    const ctx = await initiate(plugin(), {
      path: '/sign-in/social',
      baseURL: PRODUCTION,
      origin: ALT,
      host: 'alt.example.com',
      returned: { url: authorizeURL(PRODUCTION) },
    })

    expect(ctx.context.baseURL).toBe(`${PRODUCTION}/api/auth`)
    const url = returnedURL(ctx)
    const envelope = JSON.parse(
      await symmetricDecrypt({
        key: proxyKey(SECRET),
        data: url.searchParams.get('state')!,
      }),
    )
    expect(envelope.o).toBe(ALT)
    // The provider still calls back to production, the registered URI.
    expect(url.searchParams.get('redirect_uri')).toBe(
      `${PRODUCTION}/api/auth/callback/github`,
    )
  })

  it('treats production’s own host as production', async () => {
    const ctx = await initiate(plugin(), {
      path: '/sign-in/social',
      baseURL: PRODUCTION,
      origin: PRODUCTION,
      host: 'prod.example.com',
      returned: { url: authorizeURL(PRODUCTION) },
    })

    expect(ctx.context.returned).toEqual({ url: authorizeURL(PRODUCTION) })
  })

  it('ignores an untrusted host', async () => {
    const ctx = await initiate(plugin(), {
      path: '/sign-in/social',
      baseURL: PRODUCTION,
      origin: PRODUCTION,
      host: 'evil.example.net',
      returned: { url: authorizeURL(PRODUCTION) },
    })

    expect(ctx.context.returned).toEqual({ url: authorizeURL(PRODUCTION) })
  })

  it('relays a production callback to the trusted origin that started it', async () => {
    const started = await initiate(plugin(), {
      path: '/sign-in/social',
      baseURL: PRODUCTION,
      origin: ALT,
      host: 'alt.example.com',
      returned: { url: authorizeURL(PRODUCTION) },
    })
    const ctx = productionCallback(wrappedStateOf(started), {
      host: 'prod.example.com',
      trusted: [PRODUCTION, ALT],
    })

    expect(await redirectOf(hooks(plugin()).callbackBefore(ctx))).toBe(
      `${ALT}/api/auth/callback/github?code=auth_code&state=${PROVIDER_STATE}`,
    )
  })

  it('handles a callback arriving on the trusted host, never forwarding it to itself', async () => {
    const state = await seal({ s: PROVIDER_STATE, o: ALT, t: nowSeconds() })
    const ctx = productionCallback(state, {
      host: 'alt.example.com',
      trusted: [PRODUCTION, ALT],
    })

    expect(await redirectOf(hooks(plugin()).callbackBefore(ctx))).toBeNull()
    // The token exchange must present the redirect_uri the flow started with.
    expect(ctx.context.baseURL).toBe(`${PRODUCTION}/api/auth`)
  })
})

describe('resolveProxyForwardTarget', () => {
  it('returns the refusal reason and origin instead of throwing', async () => {
    const state = await seal({
      s: PROVIDER_STATE,
      o: PREVIEW,
      t: nowSeconds() - 1000,
    })

    expect(
      await resolveProxyForwardTarget({
        basePath: '/api/auth',
        currentURL: PRODUCTION,
        params: { id: 'github' },
        path: '/callback/:id',
        query: { state },
        secret: SECRET,
        allowForwardTo: () => true,
      }),
    ).toEqual({ type: 'refused', reason: 'expired', origin: PREVIEW })
  })
})

describe('resolveRequestOrigin', () => {
  const headers = (init: Record<string, string>) => ({
    headers: new Headers(init),
  })

  it('reads nothing without a trusted list', () => {
    expect(
      resolveRequestOrigin(headers({ host: 'alt.example.com' }), undefined, PRODUCTION),
    ).toBe(PRODUCTION)
  })

  it('prefers x-forwarded-host and honours x-forwarded-proto', () => {
    expect(
      resolveRequestOrigin(
        headers({
          host: 'internal.local',
          'x-forwarded-host': 'www.alt.example.com',
          'x-forwarded-proto': 'https',
        }),
        ['https://www.alt.example.com'],
        PRODUCTION,
      ),
    ).toBe('https://www.alt.example.com')
  })

  it('reads the request URL', () => {
    expect(
      resolveRequestOrigin(
        { request: new Request(`${ALT}/api/auth/x`) },
        [ALT],
        PRODUCTION,
      ),
    ).toBe(ALT)
  })

  it('never honours a pattern, only an exact origin', () => {
    expect(
      resolveRequestOrigin(
        headers({ host: 'myapp-git-x-myteam.vercel.app' }),
        ['https://myapp-git-*-myteam.vercel.app'],
        PRODUCTION,
      ),
    ).toBe(PRODUCTION)
  })
})
