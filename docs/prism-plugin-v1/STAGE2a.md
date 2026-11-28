# Stage 2a — development candidate

Base: ba408edc7977c15f8dbaabbaa373a6d716e555c7.
Stage 1 run #8: successful baseline and feature build.

Apply scripts/apply-plugin-v1-stage2.py after overlay.
Existing Windows build workflow remains untouched.

New poll/complete endpoints use existing IPC and scoped bearer.
One outstanding job, 20s timeout, capability and result checks.
No engine or automatic download integration.

The embedded Node fixture exercises process startup, registration,
job dispatch, crash, token revocation, and stop.
No production arbitrary process launcher or insecure fallback.

AppContainer probe creates a suspended known system process
with no capabilities, checks its token and terminates it.
This is NOT a file-access or network-access denial test.
Production sandbox, handle restrictions, Job Object, real ipc.json
ACL, broker and signed update verification remain pending.
Do not enable external sidecars.

All new Rust/Windows checks await CI.
No genuine cloud or GUI test claimed.
No changes to engine, UI, IDM or port 9666.
