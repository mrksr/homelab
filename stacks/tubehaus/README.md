# TubeHaus

Private YouTube front end ([biolend83/tubehaus](https://github.com/biolend83/tubehaus), AGPL-3.0) at
https://tube.h.zfix.org. Komodo stack `tubehaus` on the home Komodo (LXC 131 `komodo-marwang`); Caddy in the home
`caddy` LXC proxies to `komodo-marwang.internal:3011`. `caddy-zfix` redirects `tube.zfix.org` to it, path and query
included.

- `web`: upstream's Caddy with the web app built in; asks `tubehaus` whether a request may pass.
- `tubehaus`: the server; library, settings, and accounts in the volume `tubehaus_data`.
- Sign-in: accounts, with "Continue with zfix.org" through the Keycloak client `tubehaus` in realm `zfix`
  (redirect URI `https://tube.h.zfix.org/api/p/auth/oidc/callback`). Its secret is `TUBEHAUS_OIDC_CLIENT_SECRET`
  in the stack environment.
- Single sign-on only (`HT_OIDC_ONLY=1`). With `TUBEHAUS_AUTH` fixed the server skips its setup code, and the first
  account becomes the owner who runs Settings → Server settings.
- YouTube is reached directly from the home connection (`HT_WARP=0`): from the zfix address and from every
  Cloudflare WARP address it tried, YouTube asked to "sign in to confirm you're not a bot" (14 Dec 2026).
- No `bgutil` PO-token service, so live streams may not play.
- Images follow `:latest`: a Komodo deploy pulls the newest release. Komodo polls for new images and shows when one
  is available; `auto_update` is on, so Komodo redeploys when a new image is out.
