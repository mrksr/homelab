# TubeHaus

Private YouTube front end ([biolend83/tubehaus](https://github.com/biolend83/tubehaus), AGPL-3.0) at
https://tube.zfix.org. Komodo stack `tubehaus` on `zfix` (LXC 103 `komodo`); Caddy on `caddy-zfix` proxies to
`komodo.zfix:3011`.

- `web`: upstream's Caddy with the web app built in; asks `tubehaus` whether a request may pass.
- `tubehaus`: the server; library, settings, and accounts in the volume `tubehaus_data`.
- Sign-in: accounts, with "Continue with zfix.org" through the Keycloak client `tubehaus` in realm `zfix`
  (redirect URI `https://tube.zfix.org/api/p/auth/oidc/callback`). Its secret is `TUBEHAUS_OIDC_CLIENT_SECRET`
  in the stack environment.
- Single sign-on only (`HT_OIDC_ONLY=1`). With `TUBEHAUS_AUTH` fixed the server skips its setup code, and the first
  account becomes the owner who runs Settings → Server settings.
- YouTube goes through Cloudflare WARP (proxy mode, inside the container): without it YouTube asked to "sign in to
  confirm you're not a bot". Needs `/dev/net/tun` in LXC 103 (`dev0: /dev/net/tun` in `/etc/pve/lxc/103.conf`) and
  `NET_ADMIN`. The WARP registration is kept in the volume `tubehaus_warp`.
- No `bgutil` PO-token service, so live streams may not play.
- Images follow `:latest`: a Komodo deploy pulls the newest release. Komodo polls for new images and shows when one
  is available; `auto_update` is off, so nothing redeploys by itself.
