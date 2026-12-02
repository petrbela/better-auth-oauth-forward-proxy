# Changelog

## 0.1.1

- Fix the `better-auth` peer range. 0.1.0 shipped with an exact `1.7.0`, so
  npm refused to install it beside any other `better-auth` version. It is now
  `>=1.7.0 <2`, as documented.

## 0.1.0

First release.

- `oAuthForwardProxy` (also exported as `oAuthProxy`): production forwards the
  provider's callback to the deployment that started the flow, which does its
  own token exchange.
- `state` carries only the original state, the originating origin and an
  issued-at time, encrypted with a key derived from the proxy `secret`.
- Production forwards only to origins its `trustedOrigins` accept (or a custom
  `allowForwardTo`), and only within `maxAge` (600 s). A refused callback lands
  on the error URL with `error=oauth_proxy_forward_refused`.
- Supports `better-auth` 1.7.x.
