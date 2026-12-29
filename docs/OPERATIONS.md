# VPS Guard - Operations Reference

**OCI-first, provider-aware Linux security hardening | standalone Python | portfolio release candidate**

An evolution of [v4.1-harden.py](https://github.com/nrikmoh/vps-hardening/blob/v4.3.1-rc.1/v4.1-harden.py). The goal is repeatable, auditable host hardening for cloud virtual machines without silently replacing existing security policies or locking out an administrator.

> **Release status:** v4.3.1 stabilization candidate. v4.3.0 user-reported OCI acceptance included successful personal SSH key + TOTP, reboot, staged removal of the Ubuntu account, no failed systemd units, successful manual health service execution and a 24/29 read-only audit. v4.3.1 has 266 local regression tests (264 passed, two environment-dependent skips required in CI). The new one-run removal, default-owned MFA transfer and formatted daily Telegram report still need live acceptance. No compliance or full multi-cloud qualification is claimed.

## Quick start — beginners

Read [BEGINNER-GUIDE.md](BEGINNER-GUIDE.md) first. You can also view built-in help without root or configuration writes:

```bash
python3 v4.2-harden.py --beginner-guide
python3 v4.2-harden.py --dry-run
```

The plain apply command now launches a provider-aware menu rather than silently selecting Balanced:

```bash
sudo python3 v4.2-harden.py
```

Select **1 (Full interactive hardening)** to review every available feature in a single session. Each module has a plain-language explanation, a risk/status label and a yes/no prompt. Enter accepts the displayed recommendation. You must approve the final plan and the existing safety confirmations before changes; all experimental operations remain opt-in and should only run in disposable labs. Select **6 (Custom)** to start with modules off, particularly if you already hardened this host. For a direct guided launch, use `sudo python3 v4.2-harden.py --profile guided`. Select **7** for audit, **8** for help, **9** for networking, **10** for Telegram, **11** for full saved evidence, **12** for TOTP, **13** for guided Ubuntu retirement, **14** for daily monitoring, **15** for a health preview, **16** for private TOTP rotation with recovery access, **17** for local accounts, or **0** to cancel.

The menu is an apply entry point, requiring sudo and an interactive terminal. `--dry-run`, `--audit-only`, `--status`, `--list-modules`, `--beginner-guide`, explicit profiles and explicit module lists do not open it. Read-only `--dry-run` without a profile continues to plan Balanced; use `--profile` or `--modules` to preview another explicit selection.

## v4.3.1: Simplified access retirement and smarter daily monitoring

The entrypoint stays named `v4.2-harden.py`; `--version` prints 4.3.1. Do not reinstall every module on an already hardened VPS.

### Retire the default Ubuntu account in one guided run

Log in directly as your new personal sudo administrator. Close existing Ubuntu sessions, review dependencies and file ownership, and independently test the personal account's provider serial-console password + sudo, SSH access and recoverable snapshot. Then run menu **13** or:

```bash
sudo python3 v4.2-harden.py --retire-default-account
```

- Personal account already has exact managed SSH key + TOTP: retain its validated enrollment and verify a fresh independent login. No secret rotation, no second recovery-admin selection.
- Only `ubuntu` has exact managed MFA: the wizard can create a separate personal enrollment (or reuse an existing valid private personal enrollment), transfer the managed PAM/SSH policy under the independent timed recovery guard and verify key-only denial plus fresh personal login before committing exclusive access. The retiring account's seed is never copied. Custom or ambiguous MFA policies are not migrated automatically.
- No supported MFA policy: pause with REVIEW; enroll MFA or reconcile custom policy before retirement.
- Confirm `REMOVE ubuntu` exactly. The same invocation verifies/restricts SSH to the personal admin, expires Ubuntu and checks personal access again, then removes only the local Ubuntu account and verifies account absence. Its files/home remain; the script never forcibly terminates active processes. A failed final login test reports REVIEW and does not claim an irreversible deletion was rolled back.
- No intermediate reboot is required by the new one-run workflow. This intentionally trades pre-deletion reboot verification for convenience, with tested personal console and snapshot required. Schedule a maintenance reboot and verify services, MFA, cloud-init and UID-owned files afterward. For maximum conservatism, use the previous staged options 4 -> 2 -> verified reboot -> 3 instead.
- Explicit secret compromise is a separate security issue: never reuse an exposed personal secret. The `--rotate-totp` recovery workflow remains opt-in, requiring an unaffected recovery administrator; it is never invoked by the retirement wizard. For existing sole-admin compromised enrollment, use an independently reviewed console-backed recovery procedure rather than weakening MFA or recreating Ubuntu.

### Daily health report

Use the existing verified private Telegram bot. If needed, set up or verify it first with `--modules telegram`. Configure the report separately, choose a time (default **08:00 VPS local timezone**), confirm actual arrival in the intended private chat, then enable the timer:

```bash
sudo python3 v4.2-harden.py --modules health
sudo systemctl start vps-hardening-health.service
sudo systemctl list-timers vps-hardening-health.timer --all
sudo journalctl -u vps-hardening-health.service -n 20 --no-pager
```

Read-only preview (no Telegram, installs, package-index refresh, scanning or configuration changes):
```bash
sudo python3 v4.2-harden.py --health-report
sudo python3 v4.2-harden.py --health-report --report-format json
```

The health report displays a color-coded status (🟢 observed OK, 🟠 attention, 🔴 critical, ⚪ information), priority actions, resource meters and organized sections with Telegram HTML bold formatting. UNKNOWN and REVIEW are orange, not green. It covers load, uptime, RAM/swap, local disk/inodes, failed systemd units, clock and reboot markers; observed SSH/MFA and default-account policy, host firewall, kernel hardening, intrusion prevention, unattended updates, AppArmor, auditd and optional mount/VPN/container checks; bounded recent SSH/system journal event counts, jail counters, listening socket counts, cached package upgrades, dpkg consistency, managed scanner scheduling/recent events and historical module failures. Unavailable or manual observations remain UNKNOWN/REVIEW. Snapshot checks are not continuous monitoring, compliance certification, live-login or external port tests, full scanner execution, or cloud firewall/IAM inspection.

Only a concise report (hostname/provider, usage and aggregate findings; no raw journal entries, login names, IP addresses, keys, seeds, tokens or chat IDs in messages) is sent using the existing root-owned Telegram configuration. The Bot API must confirm the intended private chat before sending; changing token or chat pauses delivery until the new destination is confirmed through setup. Telegram bot chats are not end-to-end encrypted. A root-owned agent copy in /usr/local/lib/vps-hardening runs through a restricted fixed-command inspection service, with no inbound port. The timer is persistent across reboot and can catch up missed schedules. Lock contention retries are bounded; failed or uncertain Telegram sends are not automatically repeated. Inspect the journal and start the service again after correcting connectivity. Change time by rerunning health setup; after upgrading the main script rerun health setup to update the installed agent. Pause reports with `sudo systemctl disable --now vps-hardening-health.timer`. Initial report delivery and timer activation are checked before commit; the installed service remains a REVIEW until the operator runs/verifies it.

### Compact terminal UI

`sudo python3 v4.2-harden.py` now groups HARDEN / SECURE ACCESS / MONITOR / INSPECT with direct shortcuts and a pending retirement task. The default apply screen shows progress, short verified evidence and beginner-friendly explanations of each module’s intended security benefit. Non-verified outcomes are explicitly marked; saved JSON includes a purpose field. Use `--verbose` on an apply run or `--status` for per-check evidence. Safety prompts, cloud firewall guidance and independent login confirmations are retained.

## Verification-first behavior (v4.2.4)

See [COMPARISON.md](COMPARISON.md) for the source-level comparison with the working Bash 2.0/3.1 enhanced editions, including non-ported risky functionality. The old Python dispatcher discarded some module results; this candidate propagates them and requires an explicit outcome. A VERIFIED module needs at least one positive check and cannot contain an unresolved REVIEW/UNKNOWN/FAILED check. The compact default shows each module result and critical failed/unknown details; full individual checks appear with --verbose and remain in saved JSON/status evidence.

| Apply status | Meaning |
|---|---|
| VERIFIED | Intended scoped live/application checks succeeded; inspect individual evidence |
| PRESERVED | Existing observed working setting retained; not newly applied |
| REVIEW | Missing, conflicting, unsupported or partially verified condition |
| SKIPPED / MANUAL | Declined or not automatically activated |
| FAILED / NOT_RUN | Failed stage or stage not reached; earlier committed stages remain |
| OPERATOR (check label) | Independent human confirmation, not an automated external proof |

Example of a local test result (illustrative, not live VPS evidence):

```text
[VERIFIED] kernel.randomize_va_space: Live value = 2; managed persistent drop-in written
[VERIFIED] sysctl: 10/10 kernel settings verified
```

Read-only audit PASS is a separate current observation; historical VERIFIED output is not proof a setting survived reboot or changed later. Exit 4 can occur even with verified core modules due to manual/review findings. Failures stop apply and unexecuted selections are listed as NOT_RUN.

### Selected controls adopted from the Bash editions

Five additional opt-in mutation modules are shown in the guided menu. Use one at a time on a disposable lab:

```bash
python3 v4.2-harden.py --dry-run --modules shared-memory,temporary-mounts,unused-protocols,core-limits,sudo-policy
sudo python3 v4.2-harden.py --modules shared-memory
```

- `shared-memory`, `temporary-mounts`: protect only existing separate tmpfs mounts. Verify live nodev/nosuid/noexec; validate and read back an existing simple fstab entry when present. Runtime-only protection remains REVIEW until persistence is established. No new mounts, removal of files or /home remounts.
- `unused-protocols`: individual unused DCCP/SCTP/RDS/TIPC choices, never force-unload; verify modprobe dry-run and not-loaded state.
- `core-limits`: restrict core dumps for the invoking local sudo user's future PAM sessions; read back the drop-in, verify a separate login shell and ask for an independent SSH observation.
- `sudo-policy`: per-user sudo timestamp caching change; visudo and matching policy check, followed by independent password-prompt confirmation. NOPASSWD rules are not silently removed.
- `legacy-review`: manual observations for other legacy controls; never blindly disable services, load global PAM rules, change DNS routing, modify GRUB lockdown, reset firewall, or switch public access to Tailscale-only.

## Personalize access safely

Preview and apply one module on an isolated test VM, with a verified recovery console and snapshot:

```bash
python3 v4.2-harden.py --dry-run --modules personalize
sudo python3 v4.2-harden.py --modules personalize
```

- Option 1 creates a **new local non-root sudo administrator**. If the current local sudo user has eligible plain public keys in a safely owned standard authorized_keys file, select the existing trusted key by fingerprint (no need to paste or generate one). Otherwise supply a valid **public key** (the `.pub` file, never the private key). Existing personal sudo accounts with verified eligible keys are retained without changing their keys or passwords; confirm independent login and sudo. Restricted keys, symlinked files, provider-managed identity and unknown key policy are not silently copied; review those manually. The script does not copy private keys. The script refuses to overwrite accounts or homes and checks effective key-only SSH globally and in the new user's connection context before setting the password with `passwd`. The password is for sudo and console; it does not turn on SSH password login. Review managed identities, other Match contexts and sudo policy. Independently verify the new login and password-prompted sudo in a second terminal. Original administrator remains unchanged even if creation is incomplete. Account creation is not rolled back by generic file backups.
- After successful TOTP activation, reconnect as the personal MFA administrator and choose the one-run wizard (option 5 / menu 13). If you prefer the advanced staged flow, **Option 4** uses an independent timed auth-only rollback to allow SSH exclusively for that admin; it verifies effective AllowUsers, key+TOTP, a fresh login and sudo, and a refused new default-user login when ubuntu exists. A personal serial-console login with local password and sudo, a recoverable snapshot and an SSH-dependency review are mandatory. Any existing custom AllowUsers policy is preserved/refused rather than merged. No existing sessions or system users are forcibly terminated.
- **Option 2** expires ubuntu only after the verified exclusive SSH policy and fresh MFA login are checked. It refuses while ubuntu still has processes. Expiration retains the account/home and writes a private checkpoint with the current boot ID. An already expired account can be checkpointed; do not delete until a later boot. Verify console, backups, cloud-init, services, cron, sudoers and UID-owned files.
- **Option 3** removes an already expired local ubuntu account only after the checkpoint matches the account IDs/expiry, a different boot ID is observed, fresh MFA and sudo and personal console recovery are confirmed, and `REMOVE ubuntu` is typed. The home/files are retained; account deletion is not reversible by the script. Review orphan numeric UID ownership and cloud-init recreation. The explicit SSH allowlist continues to deny undeclared remote users.

### Advanced alternative: reboot-confirmed staged removal (Ubuntu)

After TOTP is verified, keep a working personal MFA session and tested serial console. From the personal admin, run:

```bash
sudo python3 v4.2-harden.py --modules personalize
```

Choose **4** first; verify new personal key-plus-code login and that a new ubuntu SSH login is refused. Close any existing ubuntu sessions (do not kill services). Run the same command and choose **2** to expire ubuntu. Reboot only after testing console/snapshot recovery, reconnect as the personal administrator, confirm the services and MFA login, then run the same command and choose **3** to remove ubuntu. The script checks the actual boot ID; typing yes without a reboot is insufficient. It does not change provider IAM, cloud-init's account provisioning or destroy the home directory. If cloud-init later recreates ubuntu, the exclusive SSH allowlist continues to deny it. Local console/service accounts are separate from SSH login policy.

## SSH port retirement and firewall configuration

A local TCP listener, a host firewall rule and a cloud firewall rule are distinct. In v4.2.6, the migration first configures both old and new ports, verifies their listeners, then requires a fresh key login and sudo on the new port. Retirement is a separate explicit step. If declined, the two verified ports are retained and results remain REVIEW. A raw firewall rule without verified boot persistence prevents automatic retirement in the same run. For existing installations, choose **menu 9 → 1**, or:

```bash
sudo python3 v4.2-harden.py --modules ssh-cleanup
```

- Enter the previous port (default 22 or last recorded old port). The tool protects the selected working SSH port, requires explicit consent and a fresh independent login before changing anything.
- On a recognized old OpenSSH listener, inspect the owner, remove only exact old global Port directives in standard configuration files where needed, and reload the original activation mode under timed recovery. Socket mode verifies regenerated Listen declarations before coordinated stop of the service and socket, recreates /run/sshd, validates syntax and starts the socket. It never converts socket activation to service activation automatically. Nonstandard unit states/KillMode or unmanaged listener ownership refuse application. Never kill unrelated or unverified processes. An unresolved listener can only be blocked at the host firewall with separate consent and remains REVIEW.
- Raw OCI-style iptables: insert a narrow DROP rule for **new TCP connections** in each recoverable IP family at the beginning of INPUT. Do not flush, delete provider rules or affect established sessions deliberately. UFW: insert and verify first user deny rules per family. Earlier UFW internal paths, other nftables chains, forwarding and cloud policies are separate. Existing allow rules may remain below the deny. Not proof of all paths being closed.
- For existing raw rules.v4/rules.v6, edit only the relevant INPUT rule, use iptables-restore --test and verify read-back plus enabled netfilter-persistent. If no verified persistence file/service, mark live-only REVIEW. Never snapshot transient Fail2ban chains into new persistence files automatically.
- Before committing, require a second fresh login on the retained port and ask for independent TCP tests. If the new port is unreachable, choose recovery. If local listener, firewall, IPv6, persistence or external results are unresolved, report REVIEW rather than falsely claiming closure.

Run the external checks on your **own computer** (PowerShell):

```powershell
$Vps = "YOUR_VPS_ADDRESS"
Test-NetConnection -ComputerName $Vps -Port 22 -InformationLevel Quiet
Test-NetConnection -ComputerName $Vps -Port 29872 -InformationLevel Quiet
```

Replace 29872 with the actual retained port. Expect False for old and True for new, and open a fresh SSH login with sudo. Test every public IPv4/IPv6 address and relevant network path separately. Remove obsolete cloud-side security rules in the provider console after access verification; the script never changes cloud APIs. If an OCI NSG or security list still permits 22, remove it manually after testing. Reboot and repeat checks in a disposable lab.

**Configure an existing host firewall:** menu 9 → 2 or `sudo python3 v4.2-harden.py --modules firewall`. View IPv4/IPv6 rules, add a custom TCP/UDP port or web ports 80/443 from a selected CIDR, and verify the installed rule. Adds preserve earlier protective rules (including intrusion-prevention jumps) and raw provider policies: new raw allows go before terminal unconditional deny, UFW allows are appended. An earlier rule may still block the requested service; test externally. Do not enable UFW over OCI iptables. No automatic native/custom nftables policy editing or unrestricted firewall resets. Existing broad allows are not narrowed by adding scoped permits. Public IPv4 source: 0.0.0.0/0; public IPv6 source: ::/0 (separate operation).

### Recovering an unhealthy SSH service

After the reported v4.2.5 rollback failure, do not rerun hardening on a VPS with failed or inactive SSH units, even if the old listening process still answers TCP. Keep the current connection and open the provider recovery console. Read-only inspection:

```bash
sudo systemctl show ssh.socket -p ActiveState -p Listen -p UnitFileState
sudo systemctl show ssh.service -p ActiveState -p MainPID -p UnitFileState
sudo ss -ltnp
sudo journalctl -u ssh.socket -u ssh.service -n 50 --no-pager
```

If sshd reports a missing /run/sshd, recreating the standard root-owned runtime directory and running `sshd -t` does not itself restart listeners: `sudo install -d -o root -g root -m 0755 /run/sshd`; `sudo sshd -t`. This alone does not restore failed systemd units. Use the console for further recovery; never kill an unidentified listener or reboot a host before independent access is established.

The new rollback records exact failed commands, return codes, bounded stderr in its root-only recovery receipt, and checks original configured/listening ports and original activation mode. It does not restart SSH for a firewall-only rollback; no automatic enable/disable conversion. A coordinated socket restart may briefly interrupt new connections; existing sessions are not guaranteed to survive. Native/custom unit configurations and older socket layouts whose declarations are not regenerated are refused rather than rewritten automatically.

## Telegram setup without exposing credentials

Select menu 10 or `sudo python3 v4.2-harden.py --modules telegram`. Choose masked input (recommended): paste with your terminal's supported shortcut (Windows Terminal often Ctrl+Shift+V, or right-click), then press Enter. Stars acknowledge characters, not their contents. Copy only the token from BotFather, no surrounding quotes or line break. Press Enter at the chat-ID prompt for automatic private-chat pairing (recommended), or enter a known numeric chat ID. Open your own bot and send /start; send the unique pairing text shown by the script, then confirm. If the terminal cannot paste, choose classic invisible input or private file mode:

```bash
sudo sh -c 'umask 077; nano /root/vps-telegram-input.txt'
sudo chmod 600 /root/vps-telegram-input.txt
```

File line 1 is the bot token, line 2 the numeric chat ID or `auto`. Select method 3 and enter the file path. The file must be a regular, root-owned mode 0600 file; remove it with `sudo rm /root/vps-telegram-input.txt` after verification. Never pass credentials as CLI arguments or paste them in chat, logs or issue reports. An accepted Telegram getMe and sendMessage are required before storing new credentials. Cancel or choose 0 to skip and continue other modules; three failed input attempts skip. Rotate any credentials that were actually exposed.

If Telegram accepts the token but not the message, the script classifies API errors without printing secrets. It offers automatic pairing, a corrected ID or a same-destination retry without entering the token again. Pairing requires a unique exact private-chat message. It does not delete webhooks or acknowledge queued updates. Use a dedicated bot without another poller; if an existing poller/webhook is active, use a known chat ID or explicitly resolve the conflict yourself. Test-message acceptance is not human receipt; inspect your Telegram chat and confirm receipt before new credentials are saved. For optional interactive bot deployment, send a fresh `/help` and confirm the reply; group/channel destinations are notification-only. The bot exposes unprivileged `/status` and `/help`, not privileged operations or authentication logs. If an existing active daemon must use new credentials, pause it deliberately before reconfiguration, or reuse the verified existing credentials.

## Per-user SSH TOTP (experimental/lab)

```bash
sudo python3 v4.2-harden.py --modules totp
```

Keep two independently verified local sudo administrators, original SSH sessions, tested provider console and a snapshot. Select one administrator to protect and a different unchanged recovery account. The target must already log in with an SSH public key; the current single SSH port is preserved. The script refuses custom PAM stacks, existing custom SSH Match/Include policies and provider-managed keys. It installs the distribution authenticator package, uses an existing valid owner-only TOTP secret at mode 0400 or 0600 or enrolls the selected account interactively. It does not chmod, chown, overwrite or regenerate a valid existing secret; the upstream PAM module can legitimately rewrite it as 0400. Scan the local QR code or enter the secret privately in an authenticator app; save recovery codes offline. No secret or code belongs in a GitHub issue or run log. Ensure phone/VPS time is synchronized.

After approval an independent 10-minute recovery timer watches the PAM/SSH configuration transition. The target requires a public key **plus** an authenticator code, not a remote account password; the fallback stays key-only. From separate terminals, test key-only rejection once, a new key+OTP login and sudo, and a fallback key login and sudo. Confirm only successful tests; otherwise recovery restores tracked config without modifying the firewall. Enrollment files remain after rollback. Do not retire the recovery administrator or change SSH policies until recovery has been separately qualified. Option 4 of personalization explicitly transitions to the sole personal MFA account only after an independent personal console recovery test. Thereafter, a TOTP rerun verifies the existing sole-admin MFA policy without asking for a removed SSH fallback user. A real OCI and service-mode lab test is still needed; not a general cloud MFA solution.

## Scanner failure isolation

An invalid rkhunter config check remains FAILED, records a private diagnostic under the run backup directory, leaves the managed weekly scanner job unchanged and lets unrelated selections continue. No automatic insecure settings, baseline refresh or arbitrary configuration correction. Review the locally reported option, correct it based on trusted package documentation, then retry only `rootkit`. Package transaction failures, access-control failures and uncertain recovery still halt the run.

## Advanced quick start

Python 3.8+ is intended for the existing Ubuntu/Debian target range. Apply requires an interactive root terminal, systemd, APT, existing SSH service for network changes, and a verified out-of-band console plus a restorable snapshot.

```bash
python3 v4.2-harden.py --version
python3 v4.2-harden.py --list-modules

# No root or system modifications required for the plan
python3 v4.2-harden.py --dry-run --profile balanced
python3 v4.2-harden.py --dry-run --provider oracle --report-format json

# Read-only host observations; root improves visibility of effective SSH/firewall settings
sudo python3 v4.2-harden.py --audit-only --report-format json

# Apply only on an isolated, backed-up lab VM with tested console access
sudo python3 v4.2-harden.py --profile balanced

# Optional selective apply, after reading the plan
python3 v4.2-harden.py --dry-run --modules sysctl,updates
sudo python3 v4.2-harden.py --modules sysctl,updates

# Inspect last saved run
sudo python3 v4.2-harden.py --status --report-format json
```

The dry-run describes the selected modules, detected provider and prerequisites. It does **not** predict an exact command-by-command diff; interactive choices and validation happen during apply. It has an allow-listed read-only runner and does not initialize a file logger, backup directory, notifier, package installation, or cloud API.

Use `--provider auto` (default) for local detection, or explicitly override with `oracle`, `aws`, `gcp`, `azure`, `digitalocean`, `linode`, `vultr`, `hetzner`, `kvm`, or `other`. The provider override only changes guidance. The script refuses `--assume-yes` in apply mode.

## Provider-aware design

Provider detection uses local cloud-init cloud-id and DMI product/vendor signals, then a generic virtualization fallback. It does not query the link-local instance metadata service or obtain IAM credentials. It records which evidence was used; ambiguous Hyper-V and KVM are not asserted to be a particular cloud.

| Provider | Cloud firewall layer | Recovery path | Storage guidance |
| --- | --- | --- | --- |
| Oracle Cloud Infrastructure (primary target) | VNIC network security groups, subnet security lists; check ZPR | Instance console connection / Cloud Shell | Boot/block volume encryption and Vault key policy |
| AWS EC2 | ENI security groups, subnet network ACLs | EC2 Serial Console, if eligible | EBS encryption/KMS/snapshots |
| Google Compute Engine | VPC firewall policies/rules, instance tags/service account | Serial console, if permitted | Persistent Disk encryption/KMS, preserve OS Login |
| Microsoft Azure | Effective NSG rules on NIC and subnet | Azure Serial Console | Managed disk encryption; preserve Entra SSH extensions |
| DigitalOcean | Cloud Firewalls | Recovery Console | Provider storage/backups |
| Akamai/Linode | Cloud Firewall | LISH | Provider storage/backups |
| Vultr | Firewall group | Instance console | Provider storage/backups |
| Hetzner | Cloud Firewalls | Console/Rescue | Provider storage/backups |
| Generic / unknown | Manual upstream firewall inspection | Verified console | Manual storage/backups |

**OCI is special:** the host can already contain provider-supplied iptables rules. The script recognizes a default-deny or unconditional terminal REJECT/DROP, preserves those rules rather than flushing them or layering UFW over them, and adds only explicitly required port access when necessary. Custom/native firewall policy is not replaced automatically. Cloud security lists and NSGs must separately allow required traffic from the intended source CIDR.

Provider and networking guidance is not proof that a particular provider configuration is secure. The operator must test the actual external access path; cloud firewalls, routing, IAM, security groups, NACLs, tailscale/VPN routes, and physical console access are outside the script's control.

### Intended host matrix

| OS | Architecture | Status |
|---|---|---|
| Ubuntu 20.04 / 22.04 / 24.04 | x86_64 / ARM64 | Intended inherited targets; VM tests pending |
| Debian 11 / 12 | x86_64 / ARM64 | Intended inherited targets; VM tests pending |
| Debian 13 | x86_64 | Local read-only smoke and unit tests only; not an apply target yet |
| Other Linux / Windows / non-systemd | — | No automatic apply support |

An unlisted Debian/Ubuntu release requires `--allow-untested-os` and explicit acceptance. Other distributions (including Oracle Linux) are not supported by the APT-based apply engine. Use supported and security-maintained OS images; Ubuntu 20.04 may need appropriate extended maintenance coverage.

## Profiles

| Profile | Modules |
| --- | --- |
| minimal | SSH, host firewall, sysctl, unattended updates |
| guided (menu option 1 or `--profile guided`) | Every module offered interactively; compatible selections only |
| balanced (recommended baseline; default read-only plan) | minimal + Fail2ban and AppArmor inspection |
| maximum | balanced + auditd, Lynis and AIDE |
| docker | minimal + AppArmor inspection and Docker-aware review/config |
| custom | explicit comma-separated `--modules` selection |

The five added mutation modules are explicit opt-in, labeled lab-only, and are not selected by built-in profiles. The maximum profile is not inherently suitable for a tiny VPS. Explicitly select the modules appropriate to a workload. Neither the balanced nor maximum profiles automatically run experimental network/encryption modules.

### Changes from v4.1

- **Separate plan/audit from apply.** No simulated success used for verification; unavailable checks are unknown, not passes.
- **SSH transaction.** Detect current access port, preserve cloud identity directives, validate effective OpenSSH config, retain both old and new configured ports until independently confirmed new access and explicit retirement, and require a fresh remote login even for authentication-only changes.
- **Independent recovery.** The network stage snapshots tracked configuration, IPv4/IPv6 iptables runtime state where available, and recognized SSH activation state. A transient systemd timer invokes a separate root-owned Python recovery helper after ten minutes unless the operator confirms. It is not a full VM restore.
- **Config backups.** First snapshot wins, new files are tracked, managed writes are atomic, restrictive permissions are used, and rollback errors are recorded.
- **Idempotency-oriented core.** Unchanged managed writes are skipped; a known working AIDE database is not deleted; Docker settings are merged; existing VPN key files are not regenerated.
- **APT optimization.** Cache successful repository refresh per run; failed refresh remains retryable; installation uses a lock timeout and a noninteractive package frontend. No global unattended package cleanup or automatic reboot.
- **Credential protection.** Do not log command arguments or stdout/stderr; Telegram token entry is masked (or hidden/private-file mode); optional service receives its credential via systemd LoadCredential when available. Older systemd images use notifier-only mode. New monitoring scripts use local logs rather than exposing a bot token to curl command lines.
- **Storage safety.** LUKS module creates a new file-backed lab image only, rejects existing image/mapper names, and optionally enrolls and tests a recovery keyfile. It does not edit boot/mount config or format existing block devices.
- **Experimental and guide-only controls.** TOTP now has an opt-in per-user implementation subject to VM acceptance; SPA remains guidance-only; Livepatch guides official subscription setup; remote syslog creates a disabled example. Original v4.1 remains the historical reference.
- **Honest evidence.** Structured plan, audit, last-run state, module durations and explicit review/unknown outcomes.

## Architecture

```mermaid
flowchart TD
  A[Local inventory and provider evidence] --> B{Mode}
  B -->|Plan or audit| C[Allow-listed reads]
  C --> D[Text or JSON report]
  B -->|Apply| E[Root and TTY; snapshot and console confirmation]
  E --> F[Network config and runtime snapshot]
  F --> G[Arm independent recovery timer]
  G --> H[Apply SSH/firewall and verify second login]
  H -->|Verified| I[Commit network checkpoint]
  H -->|Failure or timeout| J[Run recovery helper]
  I --> K[Selected independent module checkpoints]
  K --> L[Host audit and run state]
```

## Run state and recovery

- Log: `/var/log/vps-hardening-v4.2.log` (root-only).
- State: `/var/lib/vps-hardening/state.json` (root-only).
- Historical run evidence: `/var/lib/vps-hardening/runs/*.json` (root-only; inspect and sanitize before sharing). Each apply stores its own version, selected results and checks rather than losing earlier evidence.
- Last verified local SSH migration and operator-reported external outcome: `/var/lib/vps-hardening/ssh-migration.json` (root-only); later audits recheck actual ports, rather than treating history as current proof.
- Configuration backups: `/var/backups/vps-harden/<timestamp>-<id>/`, including manifest where tracked.
- Network checkpoint: its backup directory also contains `network-recover.py`, `network.json`, optional iptables snapshots, and a recovery receipt if invoked. The actual directory is printed by the script.

Protected tool commands and atomic file writes share the recovery helper's lock and are limited by the time remaining before rollback. This reduces the risk of a late write racing recovery; asynchronous service jobs, process interruption and timer behavior still require fault-injection tests on real Linux VMs. Do not make concurrent administrative firewall or SSH changes while a network checkpoint is armed. The helper can restore tracked config and replay captured iptables tables, but cannot restore arbitrary native nftables policy, package state, cloud firewall rules, external workload state, or survive a reboot of the VM as a transient timer. It does not promise the original SSH session will survive. If recovery fails, use the provider console and VM snapshot. The script deliberately keeps committed earlier checkpoints if a later independent module fails; do not assume a full-run rollback.

| Exit status | Meaning |
| --- | --- |
| 0 | Successful command, or no host review/unknown findings in apply/audit |
| 2 | Invalid or unsupported prerequisites/options |
| 4 | Review or unknown host findings; manual investigation needed |
| 5 | Apply stopped/partial, recovery may be required |
| 130 | User interrupted/aborted |

Provider controls are reported as MANUAL rather than automatically certified. The overall audit is not a CIS score and is not a compliance certification.

## Development and evidence

```bash
python3 -m py_compile v4.2-harden.py tests/test_hardening.py tests/test_verification.py
python3 -m unittest discover -s tests -v
```

No root or third-party Python package is needed for the tests. **Historical v4.2.4 evidence: 118 local regression tests passed** using Python 3.12.16 in the development workspace. The suite exercises provider fixtures, CLI overrides, read-only isolation, backup first-write behavior, rollback failure tracking, recovery helper idempotency, guard behavior with mocked systemd commands, key enrollment command ordering, AIDE baseline preservation, Docker config merge, local old-port closure, explicitly reported external observations, durable migration history, safe public-key reuse, recovery locking and conflicting intrusion engines. The additional 30 tests cover dispatch result loss, explicit verification contract, effective APT policy, AppArmor, Fail2ban runtime, audit watches, mount options and generated cron-script syntax. The exact test output is included in TEST-RESULTS.txt.

The CI workflow pins Ubuntu 24.04 and tests Python 3.8, 3.10 and 3.12. v4.2.0 and v4.2.1 prereleases passed all six GitHub checks. The user-reported v4.2.1 OCI trial processed 13 selected entries, including a successful operator-confirmed SSH change, auditd activation and a failed Telegram verification. See OCI-VALIDATION.md for sanitized evidence and unresolved checks. The user reported six passing CI checks for v4.2.2 PR #3. This v4.3.1 candidate requires new CI and live lab tests. No live apply was executed by the assistant. See VALIDATION.md for reproducible acceptance criteria and a portfolio-ready evidence checklist.

## Threat model and limitations

This is a defensive host security automation project, not an intrusion tool. It helps reduce accidental exposure, weak host settings, brute-force risk, and config drift. It does not protect against a compromised root account, cloud control-plane compromise, malicious provider, insecure applications, exposed container ports, or physical attacks.

- Password/TOTP policy is not blindly changed: a verified non-root admin path must exist first, and cloud-managed identity/MFA may require manual review.
- A host firewall being active does not prove its rules or upstream cloud policies are correct; Docker published ports require a backend-specific review.
- Optional helpers (WireGuard, GeoIP, AIDE, auditd, CrowdSec, rootkit tools, OpenSCAP) remain unqualified across distros and workloads. Review their runtime configuration, repository availability, resource cost, and failure output in an isolated VM. Do not assume their execution implies success.
- No external package installer scripts are downloaded and executed by the core. Optional packages may require manually configured trusted/signed repositories.
- Local LUKS keyfiles on the same unencrypted root disk do not protect against theft of both the disk and key. Store recovery material separately.
- Rootkit/AIDE baselines are only meaningful if established on a known-clean, verified system.
- No performance benchmark across real cloud machines has been performed.

## References

- [OCI security lists](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/securitylists.htm) · [OCI NSGs](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/networksecuritygroups.htm) · [OCI console](https://docs.oracle.com/en-us/iaas/Content/Compute/References/serialconsole.htm)
- [AWS security groups](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security-groups.html)
- [Google Cloud firewall rules](https://cloud.google.com/firewall/docs/firewalls)
- [Azure NSGs](https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview) · [Azure Serial Console](https://learn.microsoft.com/troubleshoot/azure/virtual-machines/linux/serial-console-linux)
- [OpenSSH effective configuration](https://man.openbsd.org/sshd.8) · [sshd_config](https://man.openbsd.org/sshd_config)
- [Docker firewall behavior](https://docs.docker.com/engine/network/packet-filtering-firewalls/)
- [LUKS keyslot enrollment](https://man7.org/linux/man-pages/man8/cryptsetup-luksaddkey.8.html)
- [systemd service credentials](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)

Upstream project: [nrikmoh/vps-hardening](https://github.com/nrikmoh/vps-hardening). Keep original repository licensing and attribution; this release candidate does not invent a license.
