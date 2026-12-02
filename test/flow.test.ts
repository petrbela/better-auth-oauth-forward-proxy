/**
 * The whole forward flow through two real `betterAuth()` instances, with no
 * network: a genericOAuth provider whose token exchange and user info are
 * stubbed.
 *
 * - production: the redirect URI registered with the provider;
 * - preview: where the user signs in, with its own database and its own
 *   `BETTER_AUTH_SECRET`. Only the proxy `secret` is shared.
 */
import { beforeEach, describe, expect, it } from 'bun:test'
import { type BetterAuthPlugin, betterAuth } from 'better-auth'
import { memoryAdapter } from 'better-auth/adapters/memory'
import { createAuthMiddleware } from 'better-auth/api'
import { genericOAuth } from 'better-auth/plugins'
import { oAuthForwardProxy } from '../src/index.js'

const PRODUCTION = 'https://prod.example.com'
const PREVIEW = 'http://localhost:3000'
const PROXY_SECRET = 'shared-proxy-secret-0123456789abcdef0123456789'
const PROVIDER_CALLBACK = `${PRODUCTION}/api/auth/callback/test`

type TokenCall = { code: string; redirectURI: string }

const createDb = () => ({
  user: [] as unknown[],
  session: [] as unknown[],
  account: [] as unknown[],
  verification: [] as unknown[],
})

function createInstance(opts: {
  baseURL: string
  secret: string
  trustedOrigins?: string[]
  tokenCalls: TokenCall[]
  db: ReturnType<typeof createDb>
  userInfo: () => { id: string; email: string; name: string }
  extraPlugins?: BetterAuthPlugin[]
}) {
  return betterAuth({
    baseURL: opts.baseURL,
    secret: opts.secret,
    database: memoryAdapter(opts.db),
    trustedOrigins: opts.trustedOrigins,
    logger: { disabled: true },
    rateLimit: { enabled: false },
    plugins: [
      genericOAuth({
        config: [
          {
            providerId: 'test',
            clientId: 'client-id',
            clientSecret: 'client-secret',
            authorizationUrl: 'https://provider.example.com/authorize',
            tokenUrl: 'https://provider.example.com/token',
            // `redirectURI` deliberately unset: the flow must get production's
            // from the base URL rewrite.
            getToken: async (data: { code: string; redirectURI: string }) => {
              opts.tokenCalls.push({
                code: data.code,
                redirectURI: data.redirectURI,
              })
              return {
                accessToken: `access-${data.code}`,
                tokenType: 'Bearer',
              }
            },
            getUserInfo: async () => ({
              ...opts.userInfo(),
              emailVerified: true,
            }),
          },
        ],
      }),
      ...(opts.extraPlugins ?? []),
      oAuthForwardProxy({ productionURL: PRODUCTION, secret: PROXY_SECRET }),
    ],
  })
}

/** `name=value` pairs from a response's Set-Cookie headers, merged into a jar. */
function collectCookies(response: Response, jar: Map<string, string>) {
  for (const header of response.headers.getSetCookie()) {
    const [pair] = header.split(';')
    const eq = pair!.indexOf('=')
    const name = pair!.slice(0, eq).trim()
    const value = pair!.slice(eq + 1).trim()
    if (value) jar.set(name, value)
    else jar.delete(name)
  }
}

const cookieHeader = (jar: Map<string, string>) =>
  [...jar].map(([name, value]) => `${name}=${value}`).join('; ')

describe('forward flow through real Better Auth instances', () => {
  let production: ReturnType<typeof createInstance>
  let preview: ReturnType<typeof createInstance>
  let previewDb: ReturnType<typeof createDb>
  let productionDb: ReturnType<typeof createDb>
  let productionTokenCalls: TokenCall[]
  let previewTokenCalls: TokenCall[]
  let userInfo: { id: string; email: string; name: string }

  beforeEach(() => {
    delete process.env.BETTER_AUTH_URL
    productionTokenCalls = []
    previewTokenCalls = []
    previewDb = createDb()
    productionDb = createDb()
    userInfo = { id: 'provider-user-1', email: 'ada@example.com', name: 'Ada' }

    production = createInstance({
      baseURL: PRODUCTION,
      secret: 'production-auth-secret-0123456789abcdef0123',
      trustedOrigins: [PREVIEW],
      tokenCalls: productionTokenCalls,
      db: productionDb,
      userInfo: () => userInfo,
    })
    preview = createInstance({
      baseURL: PREVIEW,
      secret: 'preview-auth-secret-0123456789abcdef01234567',
      tokenCalls: previewTokenCalls,
      db: previewDb,
      userInfo: () => userInfo,
    })
  })

  /** Start a flow on the preview and walk it back through production. */
  async function runFlow(path: string, body: unknown, jar: Map<string, string>) {
    const start = await preview.handler(
      new Request(`${PREVIEW}/api/auth${path}`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: PREVIEW,
          ...(jar.size ? { cookie: cookieHeader(jar) } : {}),
        },
        body: JSON.stringify(body),
      }),
    )
    expect(start.status).toBe(200)
    collectCookies(start, jar)

    const { url } = (await start.json()) as { url: string }
    const authorize = new URL(url)
    const state = authorize.searchParams.get('state')!

    // The provider calls back to production, the registered URI.
    const relay = await production.handler(
      new Request(
        `${PROVIDER_CALLBACK}?code=the-code&state=${encodeURIComponent(state)}`,
      ),
    )
    const forwardedTo = relay.headers.get('location')

    return { authorize, state, relay, forwardedTo }
  }

  it('signs the user in on the preview, with production only forwarding', async () => {
    const jar = new Map<string, string>()
    const { authorize, state, relay, forwardedTo } = await runFlow(
      '/sign-in/social',
      { provider: 'test', callbackURL: '/dashboard' },
      jar,
    )

    expect(authorize.origin + authorize.pathname).toBe(
      'https://provider.example.com/authorize',
    )
    expect(authorize.searchParams.get('redirect_uri')).toBe(PROVIDER_CALLBACK)
    expect(state.length).toBeLessThan(500)
    expect(authorize.toString()).toContain(encodeURIComponent(state))

    expect(relay.status).toBe(302)
    const forward = new URL(forwardedTo!)
    expect(forward.origin).toBe(PREVIEW)
    expect(forward.pathname).toBe('/api/auth/callback/test')
    expect(forward.searchParams.get('code')).toBe('the-code')
    expect(forward.searchParams.get('state')).not.toBe(state)

    // Production did no token exchange and wrote nothing.
    expect(productionTokenCalls).toEqual([])
    expect(productionDb.user).toEqual([])
    expect(productionDb.session).toEqual([])

    const callback = await preview.handler(
      new Request(forward, { headers: { cookie: cookieHeader(jar) } }),
    )
    expect(callback.status).toBe(302)
    expect(callback.headers.get('location')).toBe('/dashboard')
    collectCookies(callback, jar)

    // The exchange presented the redirect_uri the flow started with.
    expect(previewTokenCalls).toEqual([
      { code: 'the-code', redirectURI: PROVIDER_CALLBACK },
    ])

    const session = await preview.api.getSession({
      headers: new Headers({ cookie: cookieHeader(jar) }),
    })
    expect(session?.user.email).toBe('ada@example.com')
    expect(previewDb.user).toHaveLength(1)
  })

  it('links a second account on the preview through /link-social', async () => {
    const jar = new Map<string, string>()
    await (async () => {
      const { forwardedTo } = await runFlow(
        '/sign-in/social',
        { provider: 'test', callbackURL: '/dashboard' },
        jar,
      )
      const callback = await preview.handler(
        new Request(forwardedTo!, { headers: { cookie: cookieHeader(jar) } }),
      )
      collectCookies(callback, jar)
    })()

    userInfo = {
      id: 'provider-user-2',
      email: 'ada@example.com',
      name: 'Ada',
    }
    const { authorize, relay, forwardedTo } = await runFlow(
      '/link-social',
      { provider: 'test', callbackURL: '/settings' },
      jar,
    )

    expect(authorize.searchParams.get('redirect_uri')).toBe(PROVIDER_CALLBACK)
    expect(relay.status).toBe(302)
    expect(new URL(forwardedTo!).origin).toBe(PREVIEW)

    const callback = await preview.handler(
      new Request(forwardedTo!, { headers: { cookie: cookieHeader(jar) } }),
    )
    expect(callback.status).toBe(302)
    expect(callback.headers.get('location')).toBe('/settings')
    expect(previewTokenCalls.at(-1)).toEqual({
      code: 'the-code',
      redirectURI: PROVIDER_CALLBACK,
    })
    expect(previewDb.account).toHaveLength(2)
    expect(productionDb.account).toEqual([])
  })

  // Better Auth deep-copies `ctx.context` when a before-hook returns a context
  // update, so the origin the proxy captured must survive that copy.
  it('still wraps the preview origin when another plugin updates the context', async () => {
    const other: BetterAuthPlugin = {
      id: 'context-updater',
      hooks: {
        before: [
          {
            matcher: (ctx) => ctx.path === '/sign-in/social',
            handler: createAuthMiddleware(async () => ({
              context: { context: { updatedBy: 'context-updater' } },
            })),
          },
        ],
      },
    }
    preview = createInstance({
      baseURL: PREVIEW,
      secret: 'preview-auth-secret-0123456789abcdef01234567',
      tokenCalls: previewTokenCalls,
      db: previewDb,
      userInfo: () => userInfo,
      extraPlugins: [other],
    })
    const jar = new Map<string, string>()
    const { authorize, forwardedTo } = await runFlow(
      '/sign-in/social',
      { provider: 'test', callbackURL: '/dashboard' },
      jar,
    )

    expect(authorize.searchParams.get('redirect_uri')).toBe(PROVIDER_CALLBACK)
    expect(new URL(forwardedTo!).origin).toBe(PREVIEW)
    const callback = await preview.handler(
      new Request(forwardedTo!, { headers: { cookie: cookieHeader(jar) } }),
    )
    expect(callback.headers.get('location')).toBe('/dashboard')
  })

  it('refuses to forward to an origin production does not trust', async () => {
    production = createInstance({
      baseURL: PRODUCTION,
      secret: 'production-auth-secret-0123456789abcdef0123',
      tokenCalls: productionTokenCalls,
      db: productionDb,
      userInfo: () => userInfo,
    })
    const jar = new Map<string, string>()
    const { relay, forwardedTo } = await runFlow(
      '/sign-in/social',
      { provider: 'test', callbackURL: '/dashboard' },
      jar,
    )

    expect(relay.status).toBe(302)
    const target = new URL(forwardedTo!)
    expect(target.origin + target.pathname).toBe(
      `${PRODUCTION}/api/auth/error`,
    )
    expect(target.searchParams.get('error')).toBe('oauth_proxy_forward_refused')
    expect(productionTokenCalls).toEqual([])
  })

  it('leaves production’s own sign-ins alone', async () => {
    const jar = new Map<string, string>()
    const start = await production.handler(
      new Request(`${PRODUCTION}/api/auth/sign-in/social`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: PRODUCTION },
        body: JSON.stringify({ provider: 'test', callbackURL: '/dashboard' }),
      }),
    )
    collectCookies(start, jar)
    const authorize = new URL(((await start.json()) as { url: string }).url)
    const state = authorize.searchParams.get('state')!

    expect(authorize.searchParams.get('redirect_uri')).toBe(PROVIDER_CALLBACK)

    const callback = await production.handler(
      new Request(
        `${PROVIDER_CALLBACK}?code=prod-code&state=${encodeURIComponent(state)}`,
        { headers: { cookie: cookieHeader(jar) } },
      ),
    )
    expect(callback.status).toBe(302)
    expect(callback.headers.get('location')).toBe('/dashboard')
    expect(productionTokenCalls).toEqual([
      { code: 'prod-code', redirectURI: PROVIDER_CALLBACK },
    ])
  })
})
