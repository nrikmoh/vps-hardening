# VPS Hardening v4.2.1

**OCI-first, provider-aware Linux security hardening | standalone Python | portfolio release candidate**

An evolution of [v4.1-harden.py](https://github.com/nrikmoh/vps-hardening/blob/main/v4.1-harden.py). The goal is repeatable, auditable host hardening for cloud virtual machines without silently replacing existing security policies or locking out an administrator.

> **Release status:** v4.2.1 guided-menu release candidate. The original v4.2.0 RC1 passed GitHub Actions on Python 3.8/3.10/3.12 and completed a Balanced-profile trial on OCI Ubuntu 24.04 x86_64 with review findings. This updated build requires fresh CI and lab validation. This is not a certified production baseline or a completed multi-cloud VM qualification. Run the acceptance plan on disposable VMs before using apply mode on a server that matters. Cloud configuration is guidance-only: no cloud API credentials, permissions, or security rules are modified.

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

Select **1 (Full interactive hardening)** to review every available feature in a single session. Each module has a plain-language explanation, a risk/status label and a yes/no prompt. Enter accepts the displayed recommendation. You must approve the final plan and the existing safety confirmations before changes; all experimental operations remain opt-in and should only run in disposable labs. Select **6 (Custom)** to start with modules off, particularly if you already hardened this host. For a direct guided launch, use `sudo python3 v4.2-harden.py --profile guided`. Select **7** for read-only auditing, **8** for help or **0** to cancel without applying.

The menu is an apply entry point, requiring sudo and an interactive terminal. `--dry-run`, `--audit-only`, `--status`, `--list-modules`, `--beginner-guide`, explicit profiles and explicit module lists do not open it. Read-only `--dry-run` without a profile continues to plan Balanced; use `--profile` or `--modules` to preview another explicit selection.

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

The maximum profile is not inherently suitable for a tiny VPS. Explicitly select the modules appropriate to a workload. Neither the balanced nor maximum profiles automatically run experimental network/encryption modules.

### Changes from v4.1

- **Separate plan/audit from apply.** No simulated success used for verification; unavailable checks are unknown, not passes.
- **SSH transaction.** Detect current access port, preserve cloud identity directives, validate effective OpenSSH config, retain previous firewall access rules for later review, and require a fresh remote login even for authentication-only changes.
- **Independent recovery.** The network stage snapshots tracked configuration, IPv4/IPv6 iptables runtime state where available, and recognized SSH activation state. A transient systemd timer invokes a separate root-owned Python recovery helper after ten minutes unless the operator confirms. It is not a full VM restore.
- **Config backups.** First snapshot wins, new files are tracked, managed writes are atomic, restrictive permissions are used, and rollback errors are recorded.
- **Idempotency-oriented core.** Unchanged managed writes are skipped; a known working AIDE database is not deleted; Docker settings are merged; existing VPN key files are not regenerated.
- **APT optimization.** Cache successful repository refresh per run; failed refresh remains retryable; installation uses a lock timeout and a noninteractive package frontend. No global unattended package cleanup or automatic reboot.
- **Credential protection.** Do not log command arguments or stdout/stderr; Telegram token entry is hidden; optional service receives its credential via systemd LoadCredential when available. Older systemd images use notifier-only mode. New monitoring scripts use local logs rather than exposing a bot token to curl command lines.
- **Storage safety.** LUKS module creates a new file-backed lab image only, rejects existing image/mapper names, and optionally enrolls and tests a recovery keyfile. It does not edit boot/mount config or format existing block devices.
- **Experimental and guide-only controls.** TOTP/SPA restriction is deferred pending per-user VM tests; Livepatch guides official subscription setup; remote syslog creates a disabled example. Original v4.1 remains the historical reference.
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
- Configuration backups: `/var/backups/vps-harden/<timestamp>-<id>/`, including manifest where tracked.
- Network checkpoint: its backup directory also contains `network-recover.py`, `network.json`, optional iptables snapshots, and a recovery receipt if invoked. The actual directory is printed by the script.

Do not make concurrent administrative firewall or SSH changes while a network checkpoint is armed. The helper can restore tracked config and replay captured iptables tables, but cannot restore arbitrary native nftables policy, package state, cloud firewall rules, external workload state, or survive a reboot of the VM as a transient timer. It does not promise the original SSH session will survive. If recovery fails, use the provider console and VM snapshot. The script deliberately keeps committed earlier checkpoints if a later independent module fails; do not assume a full-run rollback.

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
python3 -m py_compile v4.2-harden.py tests/test_hardening.py
python3 -m unittest discover -s tests -v
```

No root or third-party Python package is needed for the tests. **60 local regression tests passed** using Python 3.12.16 in the development workspace. The suite exercises provider fixtures, CLI overrides, read-only isolation, backup first-write behavior, rollback failure tracking, recovery helper idempotency, guard behavior with mocked systemd commands, key enrollment command ordering, AIDE baseline preservation, and Docker config merge. The exact test output is included in TEST-RESULTS.txt.

The CI workflow pins Ubuntu 24.04 and tests Python 3.8, 3.10 and 3.12. RC1 passed all six GitHub checks; the v4.2.1 source has not yet run in GitHub Actions, nor has its new menu been applied on a live VPS. The user-reported OCI trial of RC1 completed Balanced with a firewall REVIEW, not full provider qualification. No live apply was executed by the assistant. See VALIDATION.md for reproducible acceptance criteria and a portfolio-ready evidence checklist.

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
