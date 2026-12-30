# Changelog

## v4.3.2 — WireGuard stabilization candidate

- Fix reported OCI forwarding rejection before VPN accepts and runtime listen port/persistent UDP-rule drift; use one existing iptables-persistent owner, targeted live/saved edits, exact legacy duplicate/hook removal, link-local exclusion and validated read-back without flushing or wholesale firewall saves.
- Add menu 18 for a new IPv4 gateway, targeted repair, client public-key addition, revocation and local peer listing. Preserve existing server private key, other peers and SSH configuration. New clients generate private keys on their own device. Unsupported UFW/custom/container/routing configurations require manual review.
- Require an independent internet test plus recent handshake and increasing bidirectional counters before indicating connectivity verified; reboot and cloud path remain manual acceptance gates.
- Add privacy-preserving VPN policy observations to the daily report; rerun health setup to update the installed agent.
- 297 local regression tests executed (295 passed, 2 environment-dependent skips). No real WireGuard/iptables commands or cloud VM operations run in the developer workspace. CI and live acceptance remain pending; see docs/WIREGUARD.md.

## v4.3.1 — One-run retirement, smart daily report and post-implementation explanations

- Preserve and verify already-enrolled personal MFA; no routine regeneration or fallback prompt. When exact managed MFA belongs to Ubuntu, transfer to a new/separately existing protected personal enrollment with timed auth rollback, negative key-only test and positive shell/sudo verification. Never copy an old seed. Custom policy refuses automation.
- Single guided default-account removal (menu 13 / --retire-default-account): confirm personal console/snapshot, dependencies and typed intent; restrict SSH, expire, recheck MFA, remove only Ubuntu, read back local and NSS absence. Home retained, no forced logout or auto-reboot. Advanced staged option retains the pre-deletion reboot gate; one-run mode requires post-removal reboot acceptance.
- Telegram daily brief: colored indicators, attention counts, priority actions, organized status sections, usage meters, escaped HTML and bounded line-safe chunks. Private recipient and consent pin unchanged.
- Explain each module’s benefit and show observed evidence without labeling skipped/failed controls implemented. Clarify global SSH authentication audit labels.
- Repair only the exact known Rkhunter WEB_CMD quoted /bin/false error when revalidation succeeds; preserve disabled web updates. Missing optional SOPS package returns SKIPPED before install/key creation.
- Local 266 tests executed: 264 passed, two conditional skips (native systemd verify and actual PAM authenticator package). New workflow and report still require disposable OCI/Telegram live acceptance and CI.

## v4.3.0 — Guided access retirement, private daily monitoring, compact dashboard

- Add prominent post-MFA and startup retirement task, dedicated staged wizard (menu 13 / --retire-default-account), retaining v4.2.9 timed sole-admin verification and expiry/reboot/deletion gates. Ubuntu-only; never guess other default accounts.
- Add explicitly requested private TOTP rotation (menu 16 / --rotate-totp) with distinct verified recovery account before exclusive access, new seed verification and fresh MFA/fallback login. Preserve original SSH policy; never back up an exposed seed.
- Daily health report (menu 14 / --modules health), protected root agent, private Telegram destination validation and pin, initial receipt confirmation, persistent systemd timer, scheduled service check pending and read-only local preview (menu 15 / --health-report). Bounded checks and aggregate events; no scanner execution, raw logs, cloud API, or package refresh.
- Compact grouped dashboard, provider/system line, actionable next task, concise progress/results with --verbose or --status detailed evidence. Existing CLI entrypoint retained.
- Local 249 tests, 247 passed and two environment-dependent skips; require actual Google Authenticator and systemd unit verification in CI. No new OCI apply, Telegram delivery or real timer activation performed locally. Prior OCI v4.2.9 user-reported key+TOTP and Telegram delivery succeeded; rootkit and secrets module failures remain separate open issues.

## v4.2.9 — Correct PAM credential establishment

- OCI v4.2.8 logs confirmed the valid SSH key and authenticator code, then fatal PAM setcred permission denial. Explicitly map PAM_IGNORE to ignore in the conditional module; do not skip the authenticator. Preserve fail-closed OTP behavior and the recovery account's normal authentication path.
- Before writing live PAM or SSH configuration, use a separate process with a temporary private PAM service and actual installed modules to test cold pam_setcred for both administrators. Refuse unavailable or failing preflight. Linux-PAM with pam_start_confdir is required for automatic activation.
- Require the same verified private key during the negative key-only test and actual shell plus sudo for success. Reuse the securely owned enrolled TOTP secret. Older active managed blocks must first be restored using the verified recovery baseline. No changes to port/firewall or account retirement behavior.
- 216 tests run locally: 215 passed and one actual Google Authenticator module test skipped (package absent locally, required in CI). Old and fixed PAM control flows reproduced using native Linux-PAM and synthetic auth results; local container's blocked audit path uses a test-only audit_open fixture. No production audit bypass. Full OCI/SSH session acceptance is still required.

## v4.2.8 — TOTP enrollment correction and sole-admin finalization

- Accept both secure 0400 and 0600 Google Authenticator enrollment file modes. Check protected home, owner, regular file, one link, size and TOTP content without printing it; refuse links and permissive modes without alteration. Reuse valid enrollment. Preserve blank lines in PAM generation and support verification after the fallback user has been retired.
- Add personalization option 4: exact global SSH AllowUsers for the personal managed-MFA administrator after personal serial-console/password/sudo and snapshot confirmation. Refuse custom conflicting allowlists, validate effective MFA/allowlist and unchanged port, verify positive personal MFA and negative default login, and commit only after confirmation under independent auth-only rollback.
- Gate Ubuntu expiry/deletion on verified managed MFA and exclusive SSH access, personal console recovery, no default-account processes, expiry receipt and a changed boot ID before irreversible removal. Preserve home/files; no cloud IAM/provisioning changes.
- 206 isolated regression tests pass (21 added). Live OCI acceptance of the fixed enrollment, MFA, exclusive access and staged account removal remains pending.

## v4.2.7 — Telegram pairing, scoped SSH MFA and failure isolation

- Parse and classify Telegram API errors without raw token, URL or server response disclosure. A valid token alone does not establish message delivery. Auto-pair an exact challenge in the user's private chat, verify the accepted destination, retry a corrected destination without token reentry, and save only after accepted message. Optional private read-only bot validates a fresh /help reply separately; no privileged commands/log access.
- Implement opt-in per-local-administrator key + TOTP with package enrollment, existing secret reuse, strict standard-policy preflight, separate verified recovery admin, effective Match verification and independent timed authentication-only restoration. No host firewall/port changes. Test valid-key-only rejection, fresh key+code and unchanged fallback login plus sudo before commit.
- Mark rkhunter configuration errors FAILED with private diagnostics; no managed cron change, no automatic baseline refresh. Process unrelated selections when the optional failure is safely isolated. Stop on risky/incomplete rollback or package errors.
- 185 isolated tests pass (27 added); live Telegram, per-user TOTP, failure rollback, external port and reboot checks remain open.

## v4.2.6 — staged SSH migration and recovery correction

- Address the user-reported v4.2.5 OCI Ubuntu 24.04.5 failure: verify both old/new configured and owned listeners and an independent SSH login before explicit retirement. Declining retirement retains both ports and REVIEW; live-only raw firewall rules prevent automatic old-port retirement.
- Never disable or convert socket activation. Require a recognized active unit, KillMode=process and verified systemd/sshd listener ownership. In socket mode validate regenerated Listen declarations before coordinated unit stop, recreate /run/sshd, validate syntax, start socket, and verify owned listeners. Refuse unmanaged or unhealthy units without changes. Service mode uses reload.
- Use scoped raw/active UFW rules for new access, preserve protective rule order; new UFW retains the staged fallback allow.
- Record exact recovery command/errors and verify original activation state/config/listeners, including unwanted new candidate listener. Do not restart SSH on firewall-only recovery. No automatic recovery of an existing v4.2.5 orphaned daemon.
- 158 regression tests (15 additional). New GitHub CI, real OCI socket-mode transition, timed recovery and reboot acceptance remain pending.

## v4.2.5 — confirmed port retirement and guided network maintenance

- Add opt-in old SSH port retirement, recognized OpenSSH listener/socket repair, explicit pre/post independent login, per-family host firewall deny verification, separate local/external/boot/cloud evidence and timed recovery.
- Add a firewall editor for recognized OCI iptables and active UFW: view rules and add source-scoped TCP/UDP or HTTP/HTTPS allows, preserving earlier protective rules and provider policy. Native/custom policies remain manual; no cloud API mutation.
- Preserve existing raw persistence files by rule rather than transient runtime snapshots, validate with restore --test and inspect recovery snapshots. Missing persistence or family evidence remains REVIEW.
- Add masked and classic Telegram input, private 0600 credential file option, bounded invalid-input attempts and safe cancellation. Keep getMe and test-message verification.
- Group main menu into hardening, maintenance and inspection; add targeted network, Telegram and saved-report entry points. Windows --version/--help no longer require Linux-only imports.
- 143 isolated regression tests (25 additional); actual pseudo-terminal paste test. Live VPS firewall/socket/reboot acceptance and new CI pending.

## v4.2.4 — verification-first integration candidate

- Compare the user-supplied Bash 2.0/3.1 enhanced versions against v4.2.3; document feature differences and intentional non-porting in COMPARISON.md.
- Fix discarded port-aware module results. Require explicit outcomes, positive evidence for VERIFIED, downgrade mixed/unknown checks, print per-module outcomes and NOT_RUN selections, and keep independent root-only run reports.
- Add scoped opt-in shared memory, existing temporary mounts, unused-protocol restrictions, per-user core limits and per-user sudo caching policy; no risky global rewrites.
- Verify effective APT origins/timers, AppArmor enforcement counts/enablement, Fail2ban runtime, CrowdSec service/API/collection, auditd live watches, local account/key setup, VPN interface/peer, encrypted lab volume, tool key files, scheduled jobs and Docker config/runtime. Fix Lynis cron syntax; new Telegram config saved only after accepted test message. Avoid unverified GeoIP automation.
- 118 local regression tests (30 additional cases); local read-only plan/audit and actual apt-config parser fixtures passed. No live VPS apply or new GitHub CI yet. See validation gates.

## v4.2.3 — final stabilization candidate

- Require effective configuration and live TCP listener verification before committing an SSH port migration. Offer exact stale host-rule cleanup in the same workflow, prompt for an external client observation, keep cloud changes manual, and record last migration separately from generic run state.
- Reuse selected validated existing local public keys by fingerprint and retain already configured eligible personal administrators unchanged. Never strip key restrictions or copy private keys.
- Serialize guarded commands and atomic writes with the independent recovery helper, reserve time for recovery and refuse package changes while the guard is armed. Live fault-injection testing remains required.
- Report more explicit module outcomes and audit findings; avoid overlapping intrusion engines and unverified service success.
- 88 local regression tests (11 new). New CI, OCI reboot/rerun/recovery tests, and multi-provider VM acceptance remain pending. Not a stable or certified release.

## v4.2.2 — account personalization and old SSH rule review (release candidate)

- Add optional `personalize` module: new local sudo user, public key validation and protected password prompt; verify effective key-only SSH and independent access. Separate account expiry and explicitly confirmed removal of the already-expired default Ubuntu account, never the active user; retain home files and reject live processes. Account management is not a general rollback mechanism.
- Add optional `ssh-cleanup` module under timed network recovery: inspect old and active SSH ports, remove only exact obsolete TCP allow rules from recognized raw iptables INPUT chains with existing persistence, confirm fresh login; cloud rules remain manual.
- Audit configured SSH ports and local TCP/22 listener/legacy IPv4 allow evidence separately; warn and obtain additional confirmation for unrestricted host admin CIDRs.
- Correct version banner, hide Telegram chat ID input, refuse terminal echo fallback and invalid Telegram credential saving, explicitly report failed verification/declined LUKS and correct rootkit baseline messages. Other legacy module returns still require verification.
- 17 new local regression tests (77 total). Record sanitized v4.2.1 user-reported OCI test evidence without secrets; v4.2.2 VM and CI testing pending.

## v4.2.1 — guided-menu release candidate

- No-argument interactive menu with provider-specific console, storage and cloud-firewall guidance.
- Full guided and custom selection, with beginner explanations for all 22 module entries and one mutually exclusive intrusion-engine choice.
- Explicit profile and module commands remain available. Read-only CLI paths remain non-interactive; `--beginner-guide` prints safety and usage information.
- High-risk modules remain opt-in and guidance-only features are clearly identified. Existing apply safeguards are unchanged.
- Plan selection and cancellation occur before the root apply logger, lock, backup or state writes. Selected-module progress and review completion messages clarify the outcome.
- Twelve new local regression tests for the menu, cancellation, read-only audit, defaults, skip options and module ordering. Pin CI runner to Ubuntu 24.04; use Linux LF line endings.
- RC1 CI and the initial user-reported OCI Balanced test are prior-version evidence; requalify this candidate.

## v4.2.0 — release candidate

### Added
- OCI-first local provider classification with detection evidence and explicit override; guidance for AWS, Azure, GCP, DigitalOcean, Linode, Vultr, Hetzner and generic providers.
- Minimal, balanced, maximum, Docker and custom profiles; explicit module selection and list mode.
- Read-only dry-run and audit modes, JSON output, saved state and module timing.
- Independent ten-minute SSH/host-firewall recovery checkpoint and config backup manifest.
- Local regression suite, CI matrix, and cloud acceptance plan.

### Changed
- Preserve cloud identity configuration and validate effective SSH settings; require independent authentication test for every SSH access change.
- Preserve existing native/custom firewall rules; avoid adding UFW over stock OCI raw iptables.
- First-write snapshots, atomic managed config writes and failure-aware recovery; no global claim of rollback for package/storage actions.
- APT index refresh cached per run; security-only update policies and no automatic reboot or unused dependency removal.
- Conservative sysctl values without modifying provider routing or IPv6 router advertisement settings.
- Preserve existing Docker daemon keys, VPN keys and trusted AIDE baselines.
- Scope Telegram credentials to daemon, remove command-output credential logging, default off; monitoring uses local logs.
- No unverified downloaded bootstrap scripts for CrowdSec or SOPS.
- LUKS supports new lab file images only, with optional keyslot enrollment/testing and no automated boot entries.

### Deferred
- Automated global PAM TOTP, automatic SPA closure, existing block-device formatting, remote syslog TLS activation and Livepatch subscription attachment require a separate implementation/qualification cycle; provide guidance instead.
- Full persistent rollback command, exact per-command dry-run diff, all-OS multi-cloud apply tests, actual benchmarks, and CI/lab qualification remain outstanding.
