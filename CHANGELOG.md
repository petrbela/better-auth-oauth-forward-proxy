# Changelog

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
