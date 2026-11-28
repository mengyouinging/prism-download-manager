# Prism plugin IPC — stage 1 / v1

This is a minimal core skeleton. MIT, using only existing workspace dependencies.
No extra listener, browser host name, engine changes or GUI changes.

- HTTP loopback: the existing Prism IPC listener, dynamically assigned port.
- `POST /v1/plugins/register` with a **per-launch plugin bearer**, JSON:
  `{"plugin_id":"cloud","version":"0.1.0","protocol":1,"capabilities":["resolve","list","refresh"]}`.
- `POST /v1/plugins/heartbeat`, same bearer, JSON: `{"plugin_id":"cloud"}`.
- Successful registration returns protocol 1 and heartbeat interval 10 seconds.
  Lease is 30 seconds. A new grant replaces the old one; revoke or expiry
  rejects subsequent requests. The host's browser bearer is not accepted here;
  plugin bearers cannot authorize `/v1/message`.
- No endpoint issues grants. The future trusted supervisor calls `authorize`
  after verifying/approving and isolating the installed package. Stage 1 does
  not start a process, persist a token, expose a settings page, or dispatch
  network operations. These are deliberate unimplemented parts.
- Typed operation contract: `resolve {url}`, `list {path}`,
  `refresh {download_id}`. `ResolvedFile` carries `direct_url`, optional
  `filename`, `size`, `expires_at` (later: RFC 3339 UTC). `ListedFile` carries
  `path`, `filename`, optional `size`, `is_dir`. No RPC result routing yet.
- `checksum` is SHA-256 of the external artifact bytes, not manifest self-hash.
  SHA-256 alone does not establish publisher authenticity. A signed or
  independently trusted manifest and atomic rollback are future requirements.
- `allowed_domains` checks exact HTTPS DNS host names; it does NOT enforce
  network restrictions, DNS rebinding protection, redirect checks or prevent
  a process accessing other credentials. Before any real child is launched,
  a Windows isolation design (separate identity / AppContainer or equally
  effective restricted boundary + broker, restricted file access and egress)
  must be validated. Do not give a child the browser IPC bearer or access to
  the main app's `ipc.json`. Do not write signed URLs, cookies or tokens to logs.
- Refresh must verify size and object identity/validators before calling the
  existing manager/engine URL replacement path; equal size alone is not proof.
- No Click'n'Load/9666. No LinkSwift or OpenList code is linked into Prism.
