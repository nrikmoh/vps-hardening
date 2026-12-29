# Comparison: working Bash enhanced editions → Python v4.2.4 RC

## Sources and scope

Reviewed the two Bash scripts supplied by the project owner:
- 2.0.0-enhanced (4,498 lines including trailing blank line).
- 3.1.0-enhanced (6,668 lines including trailing blank line; adds interactive Telegram management).
- Compared against the project's v4.2.3 Python candidate and integrated selected behavior into v4.2.4.

The project owner reports the older scripts worked on their VPS. They were read as source only, not executed in development. The Python implementation retains OCI-first local provider detection, cloud instructions and guarded network changes. The new version is not a line-for-line Bash port or a claim of full feature parity.

## Why the previous version looked as though nothing was implemented

1. `run_module` returned nothing for all four port-aware handlers (Fail2ban, CrowdSec, WireGuard, GeoIP) even if they supplied a ModuleOutcome.
2. Sysctl, AIDE, rootkit scanners, Docker, secrets and several network stages could finish with no structured result. The summary fell back to "review / module returned without explicit verification."
3. The generated Lynis weekly shell script had an empty conditional body. This was detected in source comparison; the replacement is syntax-tested.
4. Existing service/configuration detection was often a review only, without concrete runtime checks. Some old Bash success messages were also optimistic: e.g. mark_completed could follow a failed service or remount warning. Adopting those messages alone would not verify the changes.

## Feature-by-feature integration

| Bash behavior | v4.2.4 implementation and evidence | Important boundary |
|---|---|---|
| SSH configuration, key detection, alternate port, socket restart | Syntax/effective config, live listener, existing eligible keys by fingerprint, fresh independent key login, local old port absent; external old/new checks reported separately | Cloud rules manual; no blind password/root shutdown; managed keys untouched |
| UFW, web ports, SSH rate limiting | Verify newly enabled UFW and default policies; check independent SSH; existing OCI iptables/UFW retained; optional exact legacy raw rule removal | No firewall reset, no assumed complete external filtering, custom/UFW stale rules reviewed manually |
| Fail2ban | Dispatch result retained; syntax, live jail, action port, retry/ban timings and enablement checked | Existing administrator policy retained, actual packet-block lab test required |
| Kernel hardening | Check every supported configured sysctl live after write; unsupported controls REVIEW | Cloud routing, forwarding, IPv6 policy and other workload tuning not blindly changed |
| Updates | Security-only effective APT patterns, periodic settings, no auto-reboot/removal, both timers active and enabled | No unattended full upgrade, purge or reboot; actual package installation occurs on schedule |
| Local user creation | Existing valid key reuse, confirmed new account sudo group and fingerprint readback, operator fresh login/password-prompted sudo; staged Ubuntu retirement | No active-account deletion or global PAM modifications; cloud-init recreation review |
| Sudo password caching | Added opt-in per-user `sudo-policy`; visudo validation, matching timeout=0 and independent repeated password prompts | No automatic NOPASSWD removal, root password lock or sudo logging changes |
| /dev/shm protection | Added `shared-memory`; verify actual nodev,nosuid,noexec; validate exact existing tmpfs fstab entry | No creation of new mounts; missing persistent entry REVIEW |
| /tmp, /var/tmp protection | Added `temporary-mounts`; only existing separate tmpfs, verify live flags and optional existing fstab | No mounting over files, no deletion/retention change or /home remount |
| Unused protocols | Added `unused-protocols`; individual DCCP/SCTP/RDS/TIPC choices, no forced unloading, dry-run modprobe policy and loaded-state recheck | No blanket disabling storage, NFS, Bluetooth, other drivers or module loading |
| Resource limits | Added `core-limits` for current local sudo account; read back drop-in, verify actual login shell limits and operator's fresh SSH limits | No global PAM rewrite or systemd/core dump configuration overwrite |
| AppArmor install and enforce | Install distro tools/enable existing profile service only with consent, check loaded/enforcing profile counts and boot enablement | No blanket enforcement or GRUB rewrite; per-profile compatibility manual |
| AIDE | Existing baseline retained; newly initialized non-empty database checked; scheduled executable and cron dispatch checked | No silent re-baseline; actual integrity scan findings separate |
| Auditd | Active service, enabled/lost counters, loaded rule list, managed portable existing-path watches checked for a fresh rule install | Existing policy retained; no immutable lock, no deletion of live custom rules, no broad daemon replacement |
| Lynis / rootkit | Verify tools, cron syntax, run-parts selection and scheduler; Lynis actual requested scan exit and index; rootkit scanner config checked | No claim clean or compliance certified; future scan results must be reviewed |
| Log forwarding | Disabled example, syntax validation if rsyslog installed | TLS receiver authentication and actual delivery manual |
| Tailscale / SPA / DNS-over-TLS / kernel lockdown / service removal / cron allowlists / global login and home policy | `legacy-review` displays selected service, DNS, account/cron and lockdown observations; SPA/MFA/Livepatch separately identified as manual | No silent DNS rewiring, port restriction, service purge, module-loading lock, global PAM or password-expiry edits; these higher-risk Bash actions not automatically ported |
| Telegram interactive management (3.1) | Verified API identity and accepted test message before saving new credentials; optional read-only service active check | No privileged remote reboot, ban/unban or arbitrary command bot; existing config retained if verification fails |
| Python-specific WireGuard, CrowdSec, LUKS, secrets, Docker, OpenSCAP | Explicit checks and structured outcomes (live service/interface, actual port/peer, LUKS header/filesystem, tool/key permissions, config/engine, scanner exit and output) | No automatic root disk encryption or external VPN peer success; real lab acceptance pending |

## Status and evidence

A selected module produces a structured result immediately when its checkpoint finishes, plus observed checks. The saved run contains the same result and checks:
- VERIFIED: the intended scoped local changes/checks succeeded. Not a certification or universal reachability claim.
- PRESERVED: observed existing working policy/service retained, not newly applied.
- REVIEW: a check is unavailable, a setting differs, external observation is absent, or only part was verified.
- SKIPPED: the operator declined or the option was skipped.
- MANUAL: no automatic activation for that control.
- FAILED: verification or execution failed. A localized rollback is attempted where available.
- NOT_RUN: a preceding interruption/failure/cancellation prevented execution.
- OPERATOR is a check label, not automatic proof: a human confirmed something such as independent SSH access.

A run can contain VERIFIED local modules while exiting 4 due to unrelated remaining review findings. No code path should turn a return value of None, a failed command, an unknown control or a requested-but-unapplied choice into VERIFIED.

## Limitations and validation gates

The five new mutation modules are lab-only and not selected by default profiles. The 118 tests are isolated local regressions using fixtures and temporary files, not live cloud evidence. Actual OCI x86_64 and Ampere ARM64 testing, rollback fault-injection, reboots, login and peer tests, package availability and other providers remain release gates. See VALIDATION.md for a reproducible test plan.

## v4.2.5 follow-up

The verification-first v4.2.4 integration is retained. The next candidate adds explicitly confirmed old-port retirement, guarded OpenSSH repair, supported host firewall configuration and secure masked Telegram input. See README and VALIDATION for scope and pending acceptance.

## v4.2.6 follow-up

The v4.2.5 OCI rollback failure motivated staged dual-port migration, original-mode preservation and exact recovery receipts. See VALIDATION.md; the design change is locally regression-tested and requires real systemd/OCI acceptance.

## v4.2.7 follow-up

Restores an actual per-user TOTP enrollment/activation path rather than porting the legacy global PAM changes. Telegram adds destination pairing and API result validation; read-only commands require a private authorized chat and an independent reply confirmation. Scanner failure remains explicit without halting independent local controls. Implementation is tested with isolated fixtures; genuine provider/PAM/Telegram acceptance remains pending.

## v4.2.8 follow-up

Corrects private Google Authenticator file validation (0400 and 0600) rather than rewriting credentials. Adds staged, managed MFA-gated single-admin SSH allowlist and default Ubuntu expiry/deletion with an actual boot-ID checkpoint and console recovery. It preserves service accounts and default-user home files. This is isolated fixture verification, not live qualification.
