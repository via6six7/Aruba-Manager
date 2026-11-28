# Aruba Manager inspection and repair

Date: 2026-11-14 (America/Los_Angeles)
Input: ArubaManager-v0.1.4.14-alpha.1-LAB-Installer.zip
Corrected build metadata: inspection-repair-20261114

## Findings corrected

| Issue | Correction | Evidence |
|---|---|---|
| **High: opening the management UI could freeze the server.** The request-body middleware returned empty ASGI request messages indefinitely after replaying the buffered body. Starlette FileResponse's disconnect listener spun without yielding, preventing the page and other requests from completing. | Forward subsequent receive calls to the real transport. | Live HTTPS browser reproduction before the fix; new transport-disconnect test and real Uvicorn HTTP/static-file regression; full product browser flow succeeds afterward. |
| Proxmox passwords lost leading/trailing spaces. | Preserve the exact password while still validating that it is present. Clear password and OTP after each submitted authorization attempt. | Browser regression fails on the original and passes on the correction. |
| Editing the Proxmox destination retained the old certificate approval and locked preparation fields. Previously approved preparation/deployment checkboxes also remained selected. | Clear the pin, trust, session and approval state; unlock preparation controls. Reauthorization uses the same reset. | Browser regression fails on the original and passes on the correction. |
| Delayed certificate/authentication/resource/preparation responses could apply to a changed destination. | Track an endpoint revision and discard stale responses; prevent duplicate authorization and install submissions. | Code review and browser-state checks. Live Proxmox races were not exercised. |
| Refreshing or reconnecting lost deployment progress and recovery credentials in the UI, although the server still held them. | Atomically register the SSE subscriber and queue a detached in-memory snapshot before live events. Restore running, completed and failed deployments. No browser storage was added. | New Go tests cover snapshot ordering, detached result copies, terminal states and fresh subscribers; browser regression restores credentials and progress. |
| Incorrect login credentials displayed “session expired.” An incorrect current password during rotation also hid the authenticated UI. | Preserve endpoint-specific authentication errors for login/password change; continue treating other 401s as session expiry. | Original-vs-corrected browser regression and real HTTPS password-change flow. |
| Expired sessions left modal dialogs and entered passwords visible. Mandatory password-change dialogs could close with Escape. | Close open dialogs, clear password inputs and cached model arrays on login reset; honor mandatory password rotation on native dialog cancel. | Browser regression and live mandatory-change/Escape/wrong-current-password checks. |
| Mobile pages overflowed at 390px and hid the only sign-out control. | Constrain grid tracks and wrap navigation; show sign-out at small widths. | All 10 application pages at 320, 390, 820 and 1440px: 40 width checks pass, with sign-out visible. |
| Verification ran a root-owned secret preflight as an ordinary user, guaranteeing failure after the earlier ownership change. | Explicitly report skipped root integration when unprivileged; run the workflow verification step as root in its isolated CI runner. | Non-root verification passes with stated skips; all 64 tests run as root in an isolated network-disabled container; actual bootstrap/preflight/overlay/secret-rotation stage also passes there. |
| Source fingerprint ordering depended on PowerShell's locale-sensitive sort. | Use ordinal relative-path sorting and regenerate both executable fingerprints with that algorithm. | Source/stamp/package verification. Native Windows PowerShell execution remains untested. |
| Installer copy described an automatic default pool and rollback behavior that did not match implementation. | Describe the optional empty pool and retention of started VMs after failure. | Static review against the installation state machine. |

## Validation completed

- Backend: **64 passed**, no skipped tests in the isolated root container. A Starlette/httpx deprecation warning remains; it does not fail the tests.
- Non-root release checks: **62 passed, 2 explicitly skipped**, migrations, 97-model catalog/reference agreement, Compose/static validation, shell and JavaScript syntax.
- Root integration: bootstrap, real UID 65532 secret permissions, preflight, overlay installation/removal and bootstrap-secret rotation passed in an isolated container.
- Installer: complete `go test -race ./...` and `go vet ./...` pass, including simulated Proxmox deployment and new reconnect tests.
- Browser regressions: all five checks pass; the same five fail against the original upload.
- Running product: real HTTPS login error, bootstrap login, required password rotation, Escape handling, incorrect-current-password error, successful password change, credential creation, profile creation, navigation and sign-out pass with no browser page errors.
- Responsive check: 40 page/viewport combinations pass (320/390/820/1440px).
- Windows AMD64 and ARM64 executables rebuilt using Go 1.27.3, CGO disabled, trimmed paths and build metadata `inspection-repair-20261114`.
- Deterministic application source archive rebuilt. Its digest sidecar, application manifest, root source manifest, executable fingerprints and complete package checksums are refreshed.

## Package and preview

The corrected ZIP contains the original package layout, corrected source, both rebuilt Windows executables and regression tests. Runtime and product versions retain their supplied alpha labels; the ZIP name and build metadata identify this correction. Use a fresh extraction and Launch-ArubaManager-Installer.cmd, which invokes Verify-Package.ps1.

The screenshots show the actual running application and installer in an isolated preview. The test database has one synthetic credential profile and wireless profile, and no connected APs. The preview database, passwords, TLS key, compiler and dependencies are excluded from the installer ZIP.

## Limits

Native Windows launch, Authenticode signing, a live Proxmox VM installation, production PostgreSQL/Chainguard image startup, and real Aruba AP communication were not tested. Executables remain unsigned alpha builds. Mocked Proxmox tests and SQLite integration are not evidence of a successful deployment against your infrastructure.

Earlier audit/fix reports in the uploaded package are retained as historical records. This report and the refreshed VALIDATION-RESULTS.txt describe the current correction.
