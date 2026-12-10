# TubeHaus

Private YouTube front end ([biolend83/tubehaus](https://github.com/biolend83/tubehaus), AGPL-3.0) at
https://tube.zfix.org. Komodo stack `tubehaus` on `zfix` (LXC 103 `komodo`); Caddy on `caddy-zfix` proxies to
`komodo.zfix:3011`.

- `web`: upstream's Caddy with the web app built in; asks `tubehaus` whether a request may pass.
- `tubehaus`: the server; library, settings, and accounts in the volume `tubehaus_data`.
- Sign-in: accounts, with "Continue with zfix.org" through the Keycloak client `tubehaus` in realm `zfix`
  (redirect URI `https://tube.zfix.org/api/p/auth/oidc/callback`). Its secret is `TUBEHAUS_OIDC_CLIENT_SECRET`
  in the stack environment.
- A new server asks for a 6-digit setup code on first open: `docker logs tubehaus-tubehaus-1`.
- No Cloudflare WARP (`HT_WARP=0`). If YouTube starts bot-checking the zfix address, WARP needs `/dev/net/tun`
  passed into LXC 103 and `cap_add: [NET_ADMIN]` here (upstream `docker-compose.yml`).
- No `bgutil` PO-token service, so live streams may not play.
- Image tags are pinned; upgrade by changing them in `compose.yaml`.
