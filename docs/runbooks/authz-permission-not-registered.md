# AuthzPermissionNotRegistered

**Alert:** `AuthzPermissionNotRegistered`
**Severity:** Critical
**Fires after:** at least 3 refusals for one API group within 15 minutes, held
for 5 minutes

## What this means

The authorization webhook turns each request into a permission, such as
`o11y.miloapis.com/logs/api.get`, and checks it against the authorization model.
When the model holds no such permission, the webhook refuses the request with
`permission '<permission>' not registered`. No role grant can fix that from the
caller's side: every caller gets a 403.

The webhook counts each of these once in `authz_decisions_total` with
`reason="permission_not_registered"`. `decision` is `denied` when subresource
authorization is on and `error` when it is off. The alert ignores `decision`, so
it fires in both modes.

Kubernetes' own API groups, every `*.k8s.io` group, are left to RBAC and never
page. Milo registers no permissions for them, so a refusal there is by design,
whether it is a controller's lease update or a person running `kubectl get
flowschemas` against Milo. `gateway.networking.k8s.io` is the exception because
Milo registers it, so its refusals still page.

The core API group still pages, since Milo registers core resources.
`notification.miloapis.com` is skipped because it refuses a steady trickle of
requests. A rise in a skipped group does not fire this alert.

## How to investigate

The commands below assume the default namespace from `config/base`,
`auth-provider-openfga-system`. Substitute the namespace you deploy into.

1. **Find the exact permission.** The webhook logs each refusal as
   `permission not found` with the permission and the request attributes.

   ```sh
   kubectl -n auth-provider-openfga-system logs \
     deploy/auth-provider-openfga-authz-webhook -c authz-webhook --since=30m \
     | grep 'permission not found'
   ```

   `kubectl logs deploy/...` reads one pod. Read each pod if the first shows
   nothing.

2. **See how widespread it is.**

   ```promql
   sum by (resource_group, decision, scope) (
     increase(authz_decisions_total{reason="permission_not_registered"}[1h])
   )
   ```

   Refusals that no registration could fix are counted under other reasons and
   never fire this alert: `resource_not_served` for a resource discovery does
   not list, such as `nodes` or impersonating a user on Milo,
   `resource_not_named` for a check that leaves the resource empty, such as one
   sent with `create secrets` as its verb, and `non_resource_request` for a URL
   such as `/metrics`. Discovery is cached for `--discovery-cache-ttl`, 5
   minutes by default, so a resource served in the last few minutes counts as
   not served until the cache refreshes.

   A refusal stays `permission_not_registered` whenever discovery cannot
   answer: discovery is down, or the requested group version failed discovery,
   such as one an unavailable aggregated APIService marks stale. A page during
   an aggregated API outage can therefore be the outage itself. Check
   `kubectl get apiservices` for one that is not `Available` before declaring a
   permission.

3. **Decide whether the permission should exist.** A permission for a resource
   or subresource that a service serves must be declared by that service. A
   newly served subresource, or subresource authorization being switched on,
   are the usual causes.

## How to resolve

- **The owning service never declared the permission.** Declare it in that
  service's `ProtectedResource` registration and roll it out, then confirm the
  counter stops rising.
- **A rollout switched on subresource authorization before the permissions
  existed.** Set `--enable-subresource-authorization=false` on the webhook,
  then declare the permissions before switching it on again.
- **The permission should not exist**, for example a client probing an
  unsupported subresource. Find the caller in the logs and fix the client.

## Related

- [authz-decision-reason-missing.md](authz-decision-reason-missing.md), the
  guard that fires when this alert cannot
