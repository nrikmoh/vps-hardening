# v4.3.1 acceptance gates — single-run account retirement and daily brief

Local 266 tests executed (264 passed, two environment-dependent skips: real Google Authenticator PAM package and systemd unit verification). Test fixtures cover already-enrolled personal MFA, exact default-to-personal managed policy generation, transfer rollback paths, inaccessible or busy account refusal, console/secret/dependency/typed-consent gates, account identity/NSS absence readback, post-delete MFA review, private HTML message recipient and escaping/chunking, severity/action grouping, optional package absence and exact Rkhunter quoting repair. No real account deletion, live SSH reconfiguration or Telegram transmission occurred in local tests.

## Live gates before stable

1. On a fresh disposable Ubuntu OCI image, create a personal admin with existing trusted SSH key and local sudo password. Configure personal MFA. From the personal login, keep a verified console, snapshot and independent session open. Run `--retire-default-account`. Verify no personal seed enrollment/rotation prompt, default login denied, Ubuntu expiry/removal observed in the same run, home retained and fresh personal MFA + sudo. Test negative paths on snapshots (busy Ubuntu, wrong typed phrase, declined console/confirmation, custom policy, missing MFA).
2. On a separate disposable lab with exact managed MFA previously assigned to Ubuntu, verify transfer with a new protected personal enrollment, then repeat with an existing valid personal enrollment. Confirm old seed never copied, key-only login refused, personal shell + sudo and old Ubuntu denial, timed rollback if a confirmation is refused or timeout expires. Keep both console and tested snapshot. No custom/default provider identities guessed.
3. After one-run completion, manually reboot in a maintenance window; verify personal login, cloud-init/account state, services, retained files and orphan UID ownership. The wizard intentionally does not require a reboot before deletion; use advanced staged options for that stronger gate. Do not assert post-reboot persistence before observing it.
4. On the current already-hardened VPS, rerun only `--modules health`; confirm delivery of colored brief, counts, priority actions, usage meter and readable formatting in the intended private chat. Start service after apply, verify result/exit code and actual receipt, then verify the next scheduled timer-triggered message. Confirm no credentials or raw logs, and changed token/chat pauses delivery.
5. Confirm Rkhunter package quoting correction on fresh Ubuntu, with unchanged disabled direct web updates, successful config-check and scheduled job readback. Optional missing SOPS package skips; never auto-download an unsigned binary.
6. Run Python 3.8/3.10/3.12 GitHub Actions and required native PAM/systemd checks. Validate external port 22 and provider firewall/IAM, and sanitize evidence before public portfolio use. Multi-cloud live validation remains outstanding.

---

# v4.3.0 acceptance gates — access retirement and daily health

Local: 249 tests run, 247 passed, two skipped (actual Google Authenticator PAM package and native systemd unit verify unavailable in this workspace). The timer calendar expression was checked with systemd-analyze calendar. Native PAM fixture retains the v4.2.9 constrained-container audit exception in tests only. New health fixture tests verify opt-in and dry-run isolation, command allowlists/timeouts, resource/aggregate event parsing, redaction, private-chat ID/type and consent pin checks, chunking, setup delivery and operator confirmation, unit readback, rollback after unit/timer failures, deferred lock and actual delivery status, dedicated rotation and one-stage retirement, compact versus detailed output. CI must run both native dependency checks on Ubuntu 24.04 / Python 3.8, 3.10 and 3.12.

Live acceptance (use a recoverable disposable OCI lab, keep the working personal key + TOTP login and unchanged SSH port):
1. If enrollment or emergency codes were exposed, rotate privately with the existing fallback account and console; require different seed and fresh personal MFA and fallback logins. Never retain or share raw secrets or enrollment output. No sole-admin rotation automatic.
2. Run retirement wizard from replacement administrator. It must refuse old/default caller, missing MFA/console, declined secret privacy, or custom allowlists. Step 1 requires positive new MFA shell+sudo and negative Ubuntu SSH test using known valid key before timer commit. Check unchanged listeners. Step 2 after closing old sessions requires matching expiry checkpoint. Post-reboot step 3 requires verified personal console/MFA, dependencies and typed confirmation; retain old home. Check user absent and no other allowed SSH user; do not claim untested provider accounts retired.
3. Pair private Telegram bot, configure daily schedule, verify intended actual receipt and timer enabled/active/next trigger. No secrets or raw logs in report. Refuse group/changed destination. After apply releases lock, run systemctl start vps-hardening-health.service; check journal for delivery success and the private chat receipt. Verify report counts against local observations, timer repetition next day and persistence after reboot. Test lock contention and network failure in lab; no false success or unlimited retry. Disable timer when desired.
4. Check CPU/RAM/disk/inode, service, clock, journal, packet filter and package metadata observations; verify unknowns remain unknown and scanner/history summaries do not claim full scans or external exposure. Review cloud-specific firewall/IAM manually. v4.2.9 reported rootkit and secrets failures are unresolved; capture only sanitized diagnostics in another run.
5. Verify compact and verbose UI across SSH terminals. Run GitHub CI, test Debian and additional cloud Linux instances before claiming broad production support.

---

# v4.2.9 targeted PAM credential regression

Reported OCI v4.2.8: SSH key was partially accepted, Google Authenticator accepted the code, PAM keyboard-interactive succeeded, then sshd reported fatal pam_setcred permission denied; time synchronized and no ban observed. The test is a post-authentication credential-establishment failure, not a bad secret. Source: Linux-PAM pam_succeed_if returns PAM_IGNORE in setcred; OpenSSH can use a separate handle from authentication. The new explicit ignore mapping continues the credential phase without bypassing the OTP during authentication.

Local: 216 tests run, 215 passed, one skipped. Real Linux-PAM dispatch tests use a temporary service, real pam_succeed_if and synthetic OTP/fallback return statuses. The restricted local kernel audit path returned PAM_SYSTEM_ERR even for pam_permit; the tests emulate unavailable kernel audit via a test-only audit_open fixture. Production does not use this fixture. The actual Google Authenticator module was not installed locally; CI must install it and require the native credential test. No live SSH configuration was changed.

Acceptance on existing recoverable OCI snapshot:
1. Verify the original recovery account and the personal account can open fresh key-only sessions after the v4.2.8 rollback. If old managed PAM block remains, restore verified original checkpoint via console before retry.
2. Run only TOTP. Confirm the isolated native credential probe for both accounts; retain existing valid enrollment. Never print the secret.
3. With the same explicit known-good key, key-only login must show partial authentication then refusal because keyboard-interactive is required. Fresh key plus new code must open a shell; verify whoami and sudo id -u returns 0. Test the recovery account independently before committing.
4. Review SSH logs for accepted keyboard-interactive AND opened session, no new fatal pam_setcred. Deliberately test rollback in a separate disposable snapshot. Reboot and rerun MFA verification before stable. Only then proceed to staged sole-admin acceptance below.

---

# v4.2.8 acceptance gates — TOTP and sole administrator

Reported OCI v4.2.7 incident: the authenticator enrollment prompt accepted the file update, then the old exact-0600 validator rejected metadata before SSH/PAM activation. Upstream authenticator PAM writes mode 0400; the exact file metadata on this VPS has not been reported. v4.2.8 accepts both 0400 and 0600. 206 isolated regression tests passed (21 new); no live SSH/PAM, account deletion, or provider console changes were performed.

1. Inspect only owner, mode, file type and link count of the existing enrollment, never its contents. Retry TOTP for the same personal admin; valid owner-only 0400/0600 secret is retained. Confirm independent key-only rejection once, key plus fresh code login and sudo, and fallback login under auth-only rollback. Test incorrect/expired code and timed recovery only on a disposable snapshot.
2. Confirm personal serial-console password login and sudo independently of ubuntu, plus recoverable snapshot and no SSH automation dependencies. Run standalone personalization option 4 from the personal admin. Observe exact effective AllowUsers and key+TOTP, unchanged SSH port/firewall, fresh personal MFA/sudo login, and refusal of a new ubuntu SSH login. Deliberately reject login confirmation on a disposable VM to validate timer recovery; test custom AllowUsers refusal.
3. Stop existing ubuntu sessions without disrupting owned services. Option 2 expires ubuntu and records boot ID; option 3 before reboot must refuse. After controlled reboot, independently check personal SSH MFA and sudo, provider console, services and exclusive policy; then option 3 with typed confirmation removes the expired local account but leaves home/files. Verify getent/passwd and effective allowlist. Rerun TOTP to check existing sole-admin configuration without fallback. Record only sanitized evidence.
4. Run new Python CI, real OCI socket and service mode integration, external port and reboot persistence, and other providers before stable promotion.

---

# v4.2.7 consolidation acceptance gates

**Local:** 185 isolated regression fixtures (27 new). They simulate Telegram getMe/sendMessage, HTTP errors, destination correction and private pairing; test scoped PAM and SSH generation, effective-policy rejection, existing secret reuse, auth-only recovery and commit refusal if key-only access is accepted; isolate invalid scanner configuration. They do not execute a real bot/PAM login or change a real server.

**Reported OCI v4.2.6:** local SSH migration checkpoint committed on Ubuntu 24.04.5; old TCP port absent, IPv4 and IPv6 deny/persistence checked, independent key login and sudo confirmed. External observation and reboot verification incomplete. Telegram token accepted but destination rejected HTTP 400; TOTP returned guidance-only; rkhunter config-check returned 1; later modules not run. No exact rkhunter option or Telegram server description was recorded.

**Required real acceptance tests before stable label:**

1. On the verified recoverable OCI lab, retry Telegram alone. Start the bot privately, paste masked token, auto-pair the exact challenge, see the test message in the correct chat. Test wrong destination, retry and no credential write on failure. If requested, deploy the unprivileged daemon and confirm fresh /help and /status responses. Validate refusal of unauthorized chats/webhooks.
2. Retain two independently verified local sudo admins and console. Enroll target privately or reuse a valid secret. Require SSH key plus TOTP for target, valid-key-only login denied, new key+OTP login and sudo success, fallback key login unchanged. Verify no port/firewall changes. Deliberately reject test confirmation and let timer expire in a separate disposable snapshot; verify original config and access. Repeat in service activation mode, after reboot and on rerun. Do not expose QR, secrets or scratch codes.
3. Inspect the actual invalid rkhunter option via its local config check, repair using package-specific documentation and re-run scanner. Verify later selected modules are processed even on isolated failure; don't refresh a trust baseline automatically.
4. Verify external TCP old/new, independent SSH authentication, SSH activation and firewall rules after reboot. Record sanitized evidence, exact commit and environment. Run Python 3.8/3.10/3.12 CI and cloud/provider acceptance gates from previous releases before stable promotion.

---

# v4.2.6 additional acceptance gates

**Reported prior-version incident (sanitized):** On OCI Ubuntu 24.04.5 x86_64, v4.2.5 failed before the independent new-port login. After recovery, TCP/22 was owned by sshd while ssh.socket was failed, ssh.service was inactive/disabled, /run/sshd was missing, and the recovery receipt contained two nonspecific systemctl errors. External TCP tests were positive on both ports but local TCP/29872 was not observed. Actual remote SSH login and failure details remain unverified. Do not treat TCP handshake alone as proof of authentication.

**Local results:** 158 regression tests passed (15 new). Mocked unit transitions and recovery receipts cover the incident, unverified listener ownership, nonstandard KillMode, socket declaration mismatch, dual-port staging, decline, persistence gate, recovery exact errors and unwanted candidate port. These are isolated tests, not real systemd socket or OCI integration qualification.

Acceptance on a **fresh disposable VPS with tested provider console**:
1. Baseline: ssh.socket/ssh.service states, KillMode, actual listener owners and original independent key login. If unhealthy or orphaned, abort before any network mutation. Test socket-activated Ubuntu 24.04 and normal daemon activation separately.
2. Stage TCP/22 and the chosen new port; verify the generated socket declaration, coordinated stop (if socket mode), runtime directory recreation, effective config/listener owners and remote key login/sudo before retirement. Check direct login on original port while still staged. Confirm that decline commits the two-port state rather than failing or inventing closure.
3. Retire the old port only after explicit confirmation and fresh independent login. Verify new port remains configured/listening and old port absent, both IP-family host deny/persistence, external TCP tests and SSH authentication. Reboot only with tested recovery console.
4. Deliberately fail new login and fail socket startup under a separate console. Verify rollback on the same activation mode, expected effective/listening ports, no unwanted candidate port, and exact failure receipt if recovery is incomplete. Test original active socket and service, service-only, firewall-only rollback, and timeout.
5. Test old socket layouts whose Listen declarations don't match (safe refusal), custom unit/unknown process refusal, and missing new access persistence (old retained). Repeat on AWS/Azure/GCP/generic supported Linux images before broader stable claims.
6. Run the GitHub Python 3.8/3.10/3.12 matrix. Record version, sanitized evidence and residual limitations; never publish actual credentials or public addresses.

---

# v4.2.5 additional acceptance gates

Local regression results: 143 tests passed (25 new). A real pseudo-terminal test confirms masked bracketed paste, explicit Enter submission and terminal state restoration. Firewall and systemd tests use isolated fixtures, not a live VPS.

On a recoverable disposable OCI Ubuntu 24.04 host, then Ubuntu/Debian images from other providers:
- Verify alternative key-based SSH and sudo, run menu 9 → 1 and decline once (no mutation). Accept the next attempt, observe old/new sockets, inspect IPv4 and IPv6 INPUT rule priority, and perform independent external checks. Test both a lingering verified ssh.socket and a foreign process on the old port. Unknown ownership must not be stopped.
- Validate a raw iptables rule with existing rules.v4/v6, a missing persistence file, and a UFW deny/allow path. Check default policies, Fail2ban jumps, OCI rules, SSH access and service connectivity. Re-run after reboot and audit. No false VERIFIED if missing family, persistence or external evidence.
- Force new-login failure and check timer recovery from a separate provider console; compare pre/post rules and SSH config. Repeat with user cancellation and timeout. No production host as initial acceptance test.
- Enter/paste a disposable Telegram bot token in your actual terminal, test bad format and Esc, test private credential file, verify message acceptance and secure configuration, and confirm skipped Telegram allows subsequent modules to run. Rotate/revoke test tokens when finished.
- Confirm new GitHub Actions matrix succeeds; attach sanitized local/remote test evidence, never actual credentials.

---

# Validation and portfolio evidence

The tests in TEST-RESULTS.txt are local regression evidence, not cloud-provider qualification. v4.2.0 RC1 passed all six GitHub Actions checks and a user-reported OCI Ubuntu 24.04 x86_64 Balanced trial completed with a raw-firewall REVIEW. The v4.2.1 live menu and services were subsequently exercised on OCI; see OCI-VALIDATION.md. The user reported six successful v4.2.2 PR #3 CI checks. The v4.2.4 candidate and v4.2.2's new account/cleanup mutation paths have not been live-tested. All acceptance tests below are pending and must be performed on isolated, authorized cloud VMs. Publish real results, including failures, rather than claiming compatibility simply because a provider can be detected.

## 1. Cloud acceptance matrix

Start with Oracle Cloud; use small disposable supported Linux instances only. Test amd64 and OCI Ampere ARM64 where available. Use snapshots, tested console access, an existing non-root sudo account, restricted provider ingress and a second terminal. Restore/delete the lab VM after completion to avoid costs.

| ID | Platform | Suggested image | Architecture | Status |
|---|---|---|---|---|
| OCI-01 | OCI with stock host iptables | Ubuntu 24.04 | ARM64 (Ampere) | Pending |
| OCI-02 | OCI | Ubuntu 22.04 | x86_64 | Pending |
| OCI-03 | OCI | Ubuntu 24.04 socket-activated SSH | x86_64 | Pending |
| AWS-01 | EC2 | Ubuntu 24.04 | x86_64 | Pending |
| AZ-01 | Azure VM | Ubuntu 24.04 | x86_64 | Pending |
| GCP-01 | Compute Engine (OS Login) | Debian 12 | x86_64 | Pending |
| GEN-01 | Generic or other VPS | Debian 12 | x86_64 | Pending |
| DOCKER-01 | VM with existing workloads | Ubuntu 24.04 | x86_64 | Pending |

## 2. Guided menu acceptance (new in v4.2.1)

On a disposable VM, verify no-argument menu launch with the correct OS/provider, then select 0; verify no new apply log/state/backups and no package or config changes. Select 8, read the guide and exit; select 7 and verify read-only audit. Select 1 and inspect all 30 module entries (Fail2ban/CrowdSec presented together), ensure recommended defaults select only Balanced, and reject the final apply plan. Verify custom defaults are off and skip flags are honored. Then select a suitable subset, take a snapshot and run the acceptance sequence below. Test one optional feature at a time before combining them. Verify a fresh SSH login and actual workload health. Confirm exit 4 is reported as REVIEW rather than failure and that unexpected errors still stop safely.

## 3. Acceptance sequence (repeat per VM)

1. Record provider, region/class (redact personal identifiers), OS release, architecture, SSH activation mode and actual firewall backend.
2. Confirm serial/console access and take a restorable snapshot. Verify a second independent SSH session and sudo access.
3. Capture a pre-hardening audit and plan. Save the JSON output outside the VM if needed. Check that dry-run makes no log/config/backup/state changes.
4. Apply the minimal profile interactively, keeping the initial port. Verify a separate session and required application functionality.
5. Repeat with balanced profile only after baseline passes.
6. Run a second apply; verify stable managed content and no unnecessary key generation or service restarts. Record any modification.
7. Test controlled fail conditions in isolated lab: rejected manual SSH confirmation; intentionally overridden SSH directive; timer expiry before confirm. Confirm access is restored using the second machine and console. Record recovery receipt, time, and residual changes. **Do not perform recovery injection on a production server.**
8. Validate a port migration in the lab, where wanted, by explicitly opening the correct source CIDR in the provider firewall. Keep the prior rule until the new access works; do not treat nondefault port as an authentication control.
9. Verify OCI provider-shipped host rules still exist and that IPv4/IPv6 connectivity behaves as intended. On AWS/Azure/GCP confirm provider-level firewall rules remain unchanged by the script.
10. Reboot only after confirming console access. Re-check SSH, rules persistence, security timers, and workload health.
11. Capture post-hardening audit and compare exact controls to pre-hardening audit. Investigate REVIEW/UNKNOWN; do not suppress them.
12. For Docker: check published ports from the authorized second machine, preserve daemon settings and test existing workloads before/after any restart.
13. Test optional modules individually with separate disposable snapshots, including AIDE baseline retention and LUKS new-image key enrollment. Do not combine experiments prematurely.

## 4. Evidence table template (fill with real data)

| Test ID | Commit SHA | OS / arch / provider | Precondition | Expected result | Observed result | Artifact | Pass / Fail |
|---|---|---|---|---|---|---|---|
| OCI-01 / plan | | | | Correct provider guidance, no writes | | redacted plan JSON | |
| OCI-01 / SSH | | | | Fresh login succeeds | | sanitized outputs | |
| OCI-01 / rollback | | | | Prior working access restored | | recovery receipt | |
| OCI-01 / rerun | | | | Keys/config preserved | | before/after hash | |
| OCI-01 / reboot | | | | Services and firewall persist | | audit JSON | |
| AWS-01 / plan & apply | | | | AWS guidance, healthy instance | | redacted audit | |
| AZ-01 / plan & apply | | | | Azure guidance, healthy instance | | redacted audit | |
| GCP-01 / plan & apply | | | | GCP guidance and OS Login retained | | redacted audit | |

Use `git rev-parse HEAD` after committing the release in your repository, and record the exact SHA used for each trial. Use test-run screenshots only after reviewing them for secrets, IPs, usernames, private hostnames, tenant IDs, and recovery credentials.

## 5. Measure performance rather than invent improvements

Record for v4.1 and v4.2 on comparable fresh disposable snapshots, with identical packages/modules and OS:

- total runtime and module duration
- number of successful APT repository refreshes
- peak RAM and disk usage during expensive scanners
- service restart count
- time to recover after controlled network failure
- number of verified, review and unknown audit controls
- change count and duration on repeat execution

v4.2's cached successful APT refresh and skipped identical managed writes are demonstrated with local tests. No end-to-end benchmark has been run.

## 6. Suggested GitHub presentation

Use the README as the technical overview, the workflow result as reproducible unit-test evidence, and the completed matrix as cloud-lab evidence. Create a GitHub Release titled **v4.2.4 — Verification-first integration (release candidate)** only after reviewing the diff and running the workflow. Promote to a stable version only when the applicable VM acceptance cases pass.

A transparent portfolio statement (after you personally run the tests):

> Evolved a standalone Linux VPS hardening automation project into an OCI-first, provider-aware tool with a separated read-only plan/audit path, guarded SSH/firewall changes, configuration backups, provider-specific operator guidance, and reproducible regression tests. Validated controls and recovery behavior in authorized disposable cloud labs; documented limitations and trade-offs.

Replace the last sentence with the exact cloud lab results you have actually completed. Be ready to explain the threat model, trade-offs around remote access, recovery deadlines, cloud-versus-host firewalls, and why test evidence is stronger than a claimed compliance score.

## 7. v4.2.2 account and obsolete-port acceptance (pending)

- On a fresh disposable Ubuntu VM, use key-only SSH and create a new local account using the public key. Confirm actual independent SSH login, password-authenticated sudo, and unchanged original user. Verify invalid/duplicate usernames, invalid keys, and refusal on password-enabled SSH without changing accounts. Inspect managed identity behavior.
- Attempt account retirement from ubuntu or as root and with ubuntu processes; verify refusal. Log in as the replacement user; expire the original only after verified snapshot, old sessions closed and dependencies reviewed. Verify new access, old login denial and restore prior expiry in lab. Reboot and confirm provider provisioning does not recreate it. On a disposable snapshot test explicit deletion of the expired local account, confirm home remains and review orphaned files; verify snapshot restore.
- After SSH migration, inspect effective ports and actual listening sockets, review stale local and cloud access separately. For recognized iptables policy use the optional cleanup under the network guard; confirm only exact obsolete rules were removed and persisted, other OCI rules unchanged, IPv4/IPv6 reviewed. Verify refusal for active/listening port, unsupported rules and failed access confirmation; test recovery timer expiry only in lab.
- Verify Telegram Chat ID hidden prompts do not echo accidentally pasted tokens, failed authentication is not saved, and skipped LUKS reports skipped. Rotate any exposed token separately.

## 8. Final stabilization acceptance (v4.2.3; pending live tests)

- Migrate on an isolated OCI Ubuntu 24.04 instance with working serial console and snapshot. Verify the old configured port and local socket disappear, new configured port and socket exist, new SSH login and sudo succeed, and stale-rule cleanup leaves unrelated rules unchanged. Repeat for IPv6 if enabled. Verify external connectivity from a separate authorized client before and after manually retiring obsolete OCI ingress; record unknown and reachable cases honestly.
- Test an old port still listening, a new port not listening, a rejected independent login, and new external port unreachable. Confirm each failed guarded migration aborts and recovery is effective. In a separate disposable snapshot, force deadline expiry during a slow command and check for late writes, recovery receipts, SSH socket/service activation and actual access. Confirm the previous access survives or restore from console/snapshot.
- Re-run the audit after unrelated module runs and reboot; confirm it rechecks the previous port and retains history without claiming an old external result still holds.
- Verify a local existing eligible key is offered by fingerprint and a new user receives only the explicitly selected public key. Verify an existing personal sudo user is not modified and its SSH login still works. Test no-key, restricted, symlinked, bad permissions, provider-managed identities and denied login cases; verify no private key copy, key policy weakening or silent overwrite.
- Re-run the same guided selection and verify service settings and workloads remain healthy. Test password-prompted sudo and retirement/reboot separately on disposable instances; retain the old user until the replacement login and recovery work.
- Check every selected optional module's reported outcomes against observed services/configuration. Validate provider detection/guidance with AWS, Azure, GCP and generic VPS images in the matrix before promoting broad support claims. Record exact commit, test conditions, results and residual manual controls.

## 9. Verification-first and adopted controls acceptance (v4.2.4; pending)

- On a disposable OCI VM choose Balanced, record every immediate outcome and compare each observation with independent commands (sshd -T, ss, fail2ban-client, sysctl, apt-config dump, systemctl and aa-status). Re-run on the same VM; distinguish changed/verified from preserved settings. Inject a mismatch (lab only) and require FAILED or REVIEW, not VERIFIED. Confirm saved state retains the same checks; verify earlier reports remain separately under runs/.
- On separate disposable snapshots, select the six additions individually (five mutation modules plus one manual review). Verify existing tmpfs flags with findmnt, fstab exact-entry preservation, runtime-only REVIEW and after-reboot behavior; do not create temporary mounts over existing directories.
- Verify unused protocol selection with modprobe dry-run and lsmod; confirm loaded/in-use modules are not unloaded and unrelated drivers remain untouched. Check the policy after reboot. Test refusal of unsupported/conflicting module policy.
- From the current local non-root sudo user, verify the core limits in a new SSH session, and repeat sudo -v after changing per-user caching. Verify NOPASSWD is not silently removed; if repeated prompts do not occur, record REVIEW. Do not change global PAM.
- Verify AIDE baseline, auditd active loaded watches and cron syntax/run-parts/scheduler. Run scheduled jobs separately; inspect actual output and errors. Verify Telegram test message acceptance; retry an invalid chat ID without replacing working configuration. Verify WireGuard client import on a separate authorized client and actual handshake; never publish private client config.
- Verify the local updated script on both OCI x86_64 and ARM64 then AWS/Azure/GCP. Record the commit, system image, exact test conditions, screenshots/sanitized JSON and rollback/reboot behavior. Unit tests and read-only smoke are not live proof.
