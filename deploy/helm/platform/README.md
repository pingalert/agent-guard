# platform chart

This chart deploys the control and governance plane. The data plane is not part of it.

## Identity provider and licence

Sign-in goes through your OIDC identity provider, configured at install with `idp.protocol` (`oidc`), `idp.issuer`,
`idp.clientID`, `idp.secretName` (a Secret with the key `client-secret`) and `idp.bootstrapAdminGroup` (the IdP group
whose members are admin at first sign-in). Register the application in the IdP with the redirect URI
`https://<ingress.host>/auth/callback` and the sign-out URL `https://<ingress.host>/` (`helm install` prints both for
your values). Before every install and upgrade, a hook Job checks the issuer's discovery
document and stops the release if it is unreachable or invalid. Sign-in requests `openid profile email`, plus
`idp.extraScopes`. The install owns one tenant: `helm install` prints its id; pin it as `tenant.id`, and set it before
upgrading an install that already has a tenant. The enterprise licence is install configuration too:
`licence.secretName` names a Secret with the key `licence.json`. See
[Identity provider and licence at install](../../../docs/operator/identity-provider.md).

## Console and ingress

The console (`console.enabled`, on by default) is the web interface. With `ingress.enabled`, the ingress host serves
the console at `/`, and sends `/api`, `/v1` and `/auth` to control-api directly; with the console disabled, `/`
serves the demo UI. `console.image` is a digest reference, and `console.replicas` of 2 or more adds a
PodDisruptionBudget.

The console refuses a write whose `Origin` is not the address the browser used, which it reads from the `Host` and
`X-Forwarded-Proto` headers it receives. The ingress controller must pass `Host` through unchanged and set
`X-Forwarded-Proto` from the connection it terminated, replacing any value the client sent. ingress-nginx does both
by default; leave its `use-forwarded-headers` option off unless a trusted proxy in front of it sets the header. With
either header wrong, the console answers every write it receives with 403.

The browser's own `/v1` and `/auth` calls go to control-api through the ingress, not through the console, so in a
cluster the console's forwarding and header removal apply only to requests that reach the console itself. There,
browser writes are guarded by control-api: its `X-CSRF-Token` double-submit check and its `SameSite=Lax` session
cookies. The `X-Ent-Local-*` identity headers count only with local mock authentication, in topology `local`.

Before upgrading an existing install to a chart with the console, set `console.image` to the digest of an image you built
([no images are published](../../../docs/operator/identity-provider.md#build-the-images)) or set
`console.enabled=false`, and do not upgrade with `--reuse-values`: the reused values lack the required `console`
key, and the default image is a placeholder that cannot be pulled.
