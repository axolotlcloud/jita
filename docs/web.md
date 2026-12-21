# Web interface (jita-web)

`jita-web` is an optional web interface where approvers sign in with any OpenID Connect (OIDC) provider, such as Microsoft Entra ID, Google, or Dex, and approve, deny, or revoke requests from a browser.

## Pages and behavior

`jita-web` serves four pages:

- **Pending:** requests waiting for a decision, oldest first, with Approve and Deny behind a confirmation step.
- **Active:** grants currently in effect, with time remaining and Revoke.
- **History:** all requests, searchable and filterable by phase and grant.
- **Request:** one request in full, including requester, grant, target, duration, reason, and approval evidence.

Pages update live over server-sent events and show only requests covered by the signed-in approver's matched catalog entries (both `grants` and `subjects`). Actions are allowed only on those covered requests.

Grants without a target (`target: None`) stand out on every page and require an explicit acknowledgment before approving. Grants not `Accepted` by their `AccessProvider` are marked unavailable.

The interface follows the system light or dark theme and works without JavaScript by falling back to a confirmation page.

## Deploying jita-web

`deploy/web/` is a separate Kustomize directory so the base in `deploy/` installs without it. It contains the `jita-web` `ServiceAccount`, RBAC, `Deployment`, and `Service` objects, and an example `config.yaml` to replace in your overlay. The `jita-web` binary ships in the same container image as the controller (`/jita-web`).

1. Register an OIDC client for each sign-in source with the redirect URI `https://<your-host>/callback/<source>` (for example `https://jita.example.com/callback/sso`).
2. Create the `jita-web` `Secret` in `jita-system` with session keys, the OIDC client secret, and any webhook URLs:

   ```sh
   kubectl -n jita-system create secret generic jita-web \
     --from-literal=session-keys="$(openssl rand -base64 48)" \
     --from-file=oidc-client-secret=./client-secret \
     --from-file=discord-webhook-url=./discord-webhook-url
   ```

3. Replace `deploy/web/config.yaml` in your Kustomize overlay (for example, with a `configMapGenerator` using `behavior: replace`) with `baseURL` and one or more `sources[]` entries.
4. Apply an `IdentitySource` object for each configured source name pointing `spec.serviceAccount` at `jita-web` in `jita-system` (as in `examples/identitysource.yaml`), and add matching approver entries to the `default` `AccessCatalog`. Multiple sources in `jita-web` share the same `ServiceAccount` by each having their own `IdentitySource`.
5. Expose the `jita-web` `Service` through your ingress or gateway with TLS at the host in `baseURL`.

Serve `jita-web` at the root of its own host because session cookies use the `__Host-` prefix. Keep the separate `jita-web-metrics` `Service` internal and do not expose it through your ingress.

Consider adding a `NetworkPolicy` that allows traffic only from your ingress controller and Prometheus, and pin the image to a version or digest in your overlay. The base `Deployment` runs `replicas: 1`; running multiple replicas serves the web UI and SSE cleanly, while only the replica holding the `jita-web-notifications` `Lease` in `jita-system` sends notifications (see [Notification Lease](#notification-lease)).

### Notification Lease

When notifications are configured, `jita-web` elects one sender through the `jita-web-notifications` `Lease` in `jita-system`. Its RBAC allows only `get` and `update` on that one `Lease`. Kubernetes RBAC can't limit `create` to a name, and `create` on every `Lease` in `jita-system` would let `jita-web` create the controllers' leader-election `Lease` objects before they do. So `jita-controller`, which already manages `Lease` objects in `jita-system`, creates the empty `Lease` when it's missing and checks for it every 30 seconds (`--web-notification-lease`). No manifest ships it.

This matters for GitOps installs:

- **Argo CD** never syncs `coordination.k8s.io` `Lease` objects: they're in its built-in resource exclusions, which `resource.inclusions` can't override. jita doesn't rely on a `Lease` manifest, so `deploy/web/` works unchanged under Argo CD as long as the base `jita-controller` runs.
- **Flux** applies `Lease` manifests, but none is needed. If you upgrade from a `deploy/web/` that still had `lease.yaml` and Flux prunes, it deletes the `Lease` once; `jita-controller` creates it again within 30 seconds, and notifications pause briefly.
- **kubectl** installs need nothing extra. A `Lease` left from an earlier `lease.yaml` keeps working.

If you change `--leader-election-id` or `--leader-election-namespace` on `jita-web`, set the controller's `--web-notification-lease` to the same name in the controller's `--leader-election-namespace`, and update `resourceNames` in the `jita-web-notifications` `Role`. Otherwise create the `Lease` once yourself:

```sh
kubectl create -f - <<'EOF'
apiVersion: coordination.k8s.io/v1
kind: Lease
metadata:
  name: jita-web-notifications
  namespace: jita-system
EOF
```

A replica that can't read, create, or update the `Lease` logs an error with a hint right away and again every 30 seconds while the problem lasts, then logs `notification lease reachable again` once it recovers. Its metrics show the same:

| Metric | Description |
| --- | --- |
| `jita_web_notification_lease_healthy` | `1` when the replica's last `Lease` call succeeded or it follows a renewed `Lease` held by another replica; `0` while `Lease` calls fail, and before the first call. |
| `jita_web_notification_leader` | `1` on the replica that holds the `Lease` and sends notifications. |
| `jita_web_notification_lease_errors_total` | Failed `Lease` calls by `operation` (`get`, `create`, or `update`) and `reason` (a Kubernetes reason such as `Forbidden`, or `Timeout` when the request hits its deadline). |

These metrics exist only when notifications are configured and `--leader-elect` is on. Alert when no replica sends notifications, for example:

```yaml
- alert: JitaWebNoNotificationLeader
  expr: sum(jita_web_notification_leader) < 1 or min(jita_web_notification_lease_healthy) == 0
  for: 5m
```

`/readyz` doesn't depend on the `Lease`. The interface and approvals work without notifications, and failing readiness would take them down too.

## Configuration reference

Example `config.yaml`:

```yaml
baseURL: https://jita.example.com
namespace: jita
sources:
  - name: sso
    displayName: SSO
    oidc:
      issuer: https://login.example.com
      clientID: jita
      clientSecretFile: /var/run/secrets/jita-web/oidc-client-secret
      scopes:
        - openid
        - profile
        - email
      displayNameClaim: name
session:
  keyFile: /var/run/secrets/jita-web/session-keys
  maxAge: 1h
notifications: []
```

All secrets are read from files, typically mounted from the `jita-web` `Secret`, and never placed inline in `config.yaml`. Unknown fields are rejected when loading configuration.

### Configuration fields

| Field | Default | Description |
| --- | --- | --- |
| `baseURL` | Required | External URL at host root (must use `https`, except `http` on `localhost`). Used for redirects, `Origin` checks, and notification links. |
| `namespace` | `jita` | Namespace holding `AccessRequest` objects. |
| `sources[]` | Required (at least one) | Sign-in identity sources served by `jita-web`. Each needs a matching `IdentitySource` object in the cluster. |
| `sources[].name` | Required | Unique source name (1 to 63 characters, never `kubernetes`). Used in `AccessCatalog` approvers and `status.approvals[].by`. |
| `sources[].displayName` | `sources[].name` | Label shown on the sign-in button (for example `Microsoft`). |
| `sources[].oidc.issuer` | Required | OIDC issuer URL. |
| `sources[].oidc.clientID` | Required (or `clientIDFile`) | OAuth client ID inline. Mutually exclusive with `clientIDFile`. |
| `sources[].oidc.clientIDFile` | Required (or `clientID`) | File containing the OAuth client ID (for example a mounted `Secret` key). |
| `sources[].oidc.clientSecretFile` | None | File containing the OAuth client secret. Omit for a public client using PKCE alone. |
| `sources[].oidc.scopes` | `openid`, `profile`, `email` | OAuth scopes to request. `openid` is always added. |
| `sources[].oidc.acrValues` | None | Optional Authentication Context Class Reference values sent as the space-separated `acr_values` parameter during sign-in. |
| `sources[].oidc.displayNameClaim` | `name` | ID token claim used for the informational `displayName` on approval records, falling back to `preferred_username`, then `email`. Catalog `when` conditions always match claims by their real names. |
| `sources[].oidc.requireVerifiedEmail` | `true` | Requires `email_verified: true` before exposing `email` for matching, and lowercases ASCII letters because catalog matching is exact. Disable only if the provider guarantees users cannot choose their own `email` claim. An unverified `email` claim is treated as unknown, never as absent. |
| `session.keyFile` | Required | File containing session keys, one per line, each at least 32 bytes. The first key seals new cookies; all keys open existing ones for rotation. |
| `session.maxAge` | `1h` | Session lifetime (`1m` to `24h`). Claims are read at sign-in, so changes at the identity provider apply within this window. |
| `clientIPHeader` | None | Header set by a reverse proxy with the client address (such as `X-Forwarded-For` or `X-Real-IP`). Requires `trustedProxies`. |
| `trustedProxies` | None | CIDRs of reverse proxies allowed to set `clientIPHeader`. Without these behind a proxy, all clients share the proxy IP for failed-sign-in rate limits (IPv6 is limited per `/64`). |
| `notifications[]` | None | List of notification targets (`discord` or `webhook`). |
| `notifications[].type` | Required | `discord` or `webhook`. |
| `notifications[].name` | `discord` or `webhook` | Optional identifier for logs and metrics. |
| `notifications[].urlFile` | Required | File containing the destination webhook URL. |
| `notifications[].secretFile` | None | Optional HMAC signing key file (supported for `webhook` only). |

### Command-line flags

| Flag | Default | Description |
| --- | --- | --- |
| `--config` | `/etc/jita-web/config.yaml` | Path to the YAML configuration file. |
| `--listen-address` | `:8080` | Address for the web UI, `/healthz`, and `/readyz`. |
| `--metrics-address` | `:9090` | Address for Prometheus `/metrics` (empty disables metrics). |
| `--log-level` | `info` | Log level (`debug`, `info`, `warn`, or `error`). |
| `--leader-elect` | `true` | Enable `Lease` leader election for notification delivery (used when at least one notifier is configured). |
| `--leader-election-id` | `jita-web-notifications` | Name of the `coordination.k8s.io` `Lease` used for notification leader election. |
| `--leader-election-namespace` | `jita-system` | Namespace holding the notification leader-election `Lease`. |

Logs are written as JSON. Every sign-in and decision logs the approver's source, identity, display name, and email, so treat logs as personal data.

## Setting up an OIDC client

Any OIDC provider supporting the authorization code flow with PKCE works. `jita-web` requires the `sub` claim, `auth_time` for approver entries that check `auth_time` with `maxAge`, and any claims (`email`, `email_verified`, `groups`, `amr`, and so on) referenced by your catalog's `when` conditions.

Each source uses its own callback path `https://<your-host>/callback/<source>` and needs a matching `IdentitySource` object in the cluster. A user who signs in but does not match any catalog approver entry sees their exact `<source>:<subject>` identity and the catalog entry to add.

Claims are read at sign-in, keeping only the claim values referenced by that source's catalog entries. An approver added through a new claim value must sign out and sign in again.

### Microsoft Entra ID

1. In **App registrations**, create a registration with the **Web** redirect URI `https://<your-host>/callback/<source>` (for example `https://jita.example.com/callback/sso`).
2. Under **Certificates & secrets**, create a client secret and store it in the `jita-web` `Secret` as `oidc-client-secret`.
3. Under **Token configuration**, add the optional `auth_time` claim to the ID token and add a `groups` claim (security groups or groups assigned to the application, emitted as group IDs).
4. Add a `sources[]` entry with `oidc.issuer` set to `https://login.microsoftonline.com/<tenant-id>/v2.0` and `oidc.clientID` set to the application (client) ID.
5. Add approvers under `source: <source>` using `when` conditions on `claim: groups` (by group ID) or `claim: sub` (by subject). Entra ID does not send `email_verified`, so email matching does not work with it; leave `requireVerifiedEmail` enabled.

### Google

Create an OAuth client of type **Web application** with the redirect URI `https://<your-host>/callback/<source>`. Set `oidc.issuer` to `https://accounts.google.com` and match approvers on `claim: sub` or `claim: email` (lowercase).

### Dex

Add a static client with the redirect URI `https://<your-host>/callback/<source>` and set `oidc.issuer` to your Dex issuer URL. Dex can pass through upstream groups when `groups` is included in `oidc.scopes`.

## Sessions and step-up sign-in

`jita-web` runs the OIDC authorization code flow with PKCE, `state`, `nonce`, per-source callback paths (`/callback/<source>` matched against a sealed login cookie), RFC 9207 `iss` response validation, and full ID token verification. It rejects duplicate `iss` parameters and requires `iss` whenever discovery advertises `authorization_response_iss_parameter_supported`.

The sealed login-state cookie records a SHA-256 fingerprint of the source's security-relevant configuration (`issuer`, `clientID`, `displayNameClaim`, `requireVerifiedEmail`, `acrValues`, and `scopes`). The callback rejects a mismatch before exchanging the authorization code so an in-flight login never sends its code and PKCE verifier to a repointed provider.

Sessions are stored in AES-256-GCM sealed `__Host-` cookies (`HttpOnly`, `Secure`, `SameSite=Lax`), valid for `1h` by default, with an explicit cookie format version so cookies from older builds are rejected after an upgrade. Sign-in and approval decisions read the `default` `AccessCatalog` directly from the API server (uncached); sign-in fails closed if the catalog cannot be read.

Each session cookie stores:

- The source name, configured issuer, source configuration fingerprint, and subject (`sub`).
- For each claim referenced by that source's catalog entries, the present values and the exact set of values checked at sign-in.
- For `maxAge` claims, every valid RFC 3339 UTC timestamp from the claim, stored separately from value completeness so multi-valued time claims evaluate every timestamp without counting as complete value or absence evidence.

Any distributed claim listed in `_claim_names` (such as Entra's `groups` overage), the `hasgroups: true` overage signal, an unverified `email` claim, or a claim omitted from the ID token is recorded as unknown and never satisfies `notValues`.

An approver who does not yet satisfy a catalog entry can view its requests only if they match a positive identity condition and the only unmet conditions are on `amr`, `acr`, or `auth_time`. For a condition that step-up can resolve (such as a stale `auth_time` or missing MFA value), `jita-web` offers a new sign-in on that source using `prompt=login` and any configured `acrValues`. A new sign-in can also refresh claims that were not checked under the previous catalog, but those claims do not grant preview access until verified. `jita-web` omits `max_age=0` because Microsoft Entra ID has been observed to return an ID token that expires at issuance when `max_age=0` is sent (not documented Microsoft behavior). Providers must emit `auth_time` without `max_age` (for Entra ID, by enabling the `auth_time` ID-token optional claim as above), and `jita-web` enforces `maxAge` from the verified ID token's `auth_time` claim.

Removing a source or changing its security-relevant configuration invalidates existing sessions for that source. Removing an approver from the catalog takes effect on their next request, while adding a new `notValues` entry or claim condition requires existing sessions to sign in again before they can attest absence.

Signing out revokes the session in the replica's memory, which does not survive a restart. To end every active session at once, replace the session keys by dropping the old key from the `Secret` and restarting `jita-web`.

## Notifications and webhook signatures

`jita-web` can send notifications when a request arrives (`request.created`) and when it is approved, denied, or revoked (`request.decided`). Talos break-glass requests also notify when the credential is published (`request.issued`), released (`request.released`), or expires (`request.expired`). Discord titles are prefixed with `BREAK-GLASS`; JSON includes `request.breakGlass: true`, `request.nodes`, and, once known, `request.approver` and `request.expiresAt`.

When notifications are configured and `--leader-elect` is enabled (the default), replicas coordinate through the `jita-web-notifications` `Lease` in `jita-system`, which `jita-controller` creates (see [Notification Lease](#notification-lease)). Every replica serves the UI and SSE streams, while only the replica holding the `Lease` queues and sends notifications.

Notifications are best-effort: normally each transition is sent once, but a failover, queue overflow, or ambiguous HTTP retry can rarely drop or duplicate a notification. A replica paused past its `Lease` can still send one notification after a successor takes over, which is within this best-effort guarantee. Generic webhook retries reuse the same `X-Jita-Delivery` ID so receivers can deduplicate them. On graceful shutdown (`SIGTERM`), the leader stops accepting new notification events, drains both the worker queue and in-flight HTTP deliveries while still holding and renewing the `Lease` (up to the `10s` drain deadline), and then stops election and explicitly releases the `Lease` within a separate reserved `5s` deadline after confirming it still holds it. On involuntary leadership loss, in-flight attempts and retry waits are cancelled, queued sends are dropped, and the `Lease` is left to expire.

### Discord

```yaml
notifications:
  - type: discord
    name: ops-discord
    urlFile: /var/run/secrets/jita-web/discord-webhook-url
```

Discord notifications place requester-controlled text inside code blocks with mentions disabled.

### Generic JSON webhooks

```yaml
notifications:
  - type: webhook
    name: ops-webhook
    urlFile: /var/run/secrets/jita-web/webhook-url
    secretFile: /var/run/secrets/jita-web/webhook-secret
```

Example JSON payload for `request.decided`:

```json
{
  "event": "request.decided",
  "time": "2026-04-17T12:05:00Z",
  "request": {
    "name": "pod-exec-abcde",
    "requester": "jita/jita-requester",
    "grant": "pod-exec",
    "target": "app",
    "durationSeconds": 1800,
    "reason": "debug crashloop",
    "highImpact": false,
    "url": "https://jita.example.com/requests/pod-exec-abcde"
  },
  "decision": {
    "outcome": "Approved",
    "decidedBy": "sso:user-123",
    "decidedByName": "Alice"
  }
}
```

Webhook requests include these headers:

| Header | Description |
| --- | --- |
| `X-Jita-Event` | Event name, such as `request.created`, `request.decided`, or `request.issued`. |
| `X-Jita-Delivery` | Random 16-byte hex delivery ID, reused across retries of the same event for deduplication. |
| `X-Jita-Timestamp` | Unix timestamp in seconds when the delivery was sent. |
| `X-Jita-Signature-256` | Present when `secretFile` is set: `sha256=` followed by the hex HMAC-SHA256 of `<timestamp>.<body>`. |

Receivers should verify `X-Jita-Signature-256`, reject timestamps more than a few minutes old, and ignore repeated `X-Jita-Delivery` IDs. Treat all request fields as untrusted text and do not render them as HTML or markup.

## Web security controls

- **Browser protections:** Every state change is a `POST` with a per-session CSRF token and a same-origin `Origin` (or `Referer`) check. Responses set a strict Content Security Policy (`default-src 'self'`, no inline scripts or styles, `frame-ancestors 'none'`, `form-action 'self'`), HSTS, `X-Content-Type-Options`, and `Referrer-Policy`.
- **No external assets:** All CSS, JavaScript, and SVG assets are embedded in the binary; there are no CDNs or third-party scripts.
- **Rate limiting:** Sign-ins and approval decisions are rate-limited per client address (IPv6 per `/64`).
- **Untrusted text:** Requester-controlled fields such as `reason` are escaped, shown as quoted text with a capped length, and stripped of control and bidirectional formatting characters. Server-sent event updates carry no request data.

For the full trust model covering `jita-web`'s `ServiceAccount` and admission rules, see [Security model](security.md#approvals-and-identity-source-trust).
