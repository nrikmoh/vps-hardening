# Beginner guide — VPS Hardening v4.3.1

This is a guided, OCI-first security tool for supported Ubuntu/Debian Linux VMs, not an antivirus or compliance certification. Cloud provider detection changes the operator instructions; the tool does not access or alter cloud accounts. **Start on a disposable test VPS with a verified recovery console and a restorable backup.**

## First run

1. Download the script and the matching `SHA256SUMS` from the same [GitHub release](https://github.com/nrikmoh/vps-hardening/releases). Run `sha256sum -c SHA256SUMS` in the download directory. Stop if the hash is not OK.
2. Keep your existing SSH terminal open. Verify a **second independent login** using the existing SSH port, an authorized SSH key and a non-root user with sudo. Check your provider console and snapshot recovery first. Never paste keys, passwords, bot tokens or subscription tokens into issue reports.
3. Print the built-in guide, then preview the baseline without making changes:

   ```bash
   python3 v4.2-harden.py --beginner-guide
   python3 v4.2-harden.py --dry-run
   ```

4. Start the guided menu in an interactive terminal only:

   ```bash
   sudo python3 v4.2-harden.py
   ```

5. Select **1** for all module choices in a single plan, **3** for Balanced or **6** for custom. Read each explanation; `y` means include and `n` means skip. Enter uses the displayed default. Existing hardened machines should skip unnecessary repeat work. Selecting a module is a plan, not final apply consent. The script subsequently summarizes the plan, performs preflight and asks further confirmations. Select **7** for read-only audit, **8** for help, **9** for SSH/firewall maintenance, **10** for Telegram only, **11** for saved results, **12** for TOTP only, **0** to exit. Do not select unknown or experimental features on a server you rely on.

## Understand the options

| Feature | Plain-language meaning | Beginner advice |
|---|---|---|
| SSH | Remote access to Linux | Keep the current port. Don't disable password/root login until a second verified key-based sudo login works and managed identities/MFA are not affected. |
| Host firewall | Local inbound/outbound traffic rules | Keep existing rules and required service access. Check cloud rules separately. Never blindly flush OCI rules. |
| Sysctl | Kernel security settings | Baseline settings only; provider-specific routes remain intact. |
| Fail2ban / CrowdSec | Repeated-abuse blocking | Choose **one** in the tool; don't automatically replace an existing service. |
| Updates | Security patch scheduling | Recommended, but schedule maintenance and review required reboots. |
| AppArmor | Application confinement | Inspect existing profiles. Do not force new profiles onto workloads blindly. |
| Auditd, Lynis, AIDE, rootkit scanners, OpenSCAP | Logging, assessment and integrity tools | Optional; use a clean baseline and adequate CPU, RAM and disk. Findings do not prove compliance. |
| Telegram | Notification integration | Optional; protect bot credentials. |
| WireGuard / LUKS | VPN, new lab encryption image | Experimental; test on a separate disposable lab VM. LUKS is not automatic encryption of an existing VPS disk. |
| Shared memory, temporary mounts, unused protocols, core limits, sudo policy | Selected older Bash controls | Explicit opt-in, lab-only. Each uses actual verification; read COMPARISON.md. Never select blindly. |
| TOTP | SSH key plus authenticator code for one local admin | Experimental; verified recovery admin and tested console required. |
| SPA, Livepatch, remote syslog, GeoIP, legacy-review | Advanced access, privacy and service controls | Manual/guidance-only; remote syslog may generate a disabled example but does not activate transmission. |
| Docker | Container configuration and inspection | Only when Docker exists; review published ports and schedule any restart. |
| SOPS/age | Configuration secret encryption tools | Optional; backup keys safely. |

## Cloud rules are separate from Linux rules

Read the provider-specific instructions printed by the tool. On OCI, review the VNIC Network Security Groups and subnet Security Lists. On AWS, review the ENI security group and subnet NACL. On Azure, review effective NSG rules. On GCP, review VPC firewall rules and OS Login. Do not change or remove cloud ingress while the old access path remains necessary. Confirm a new independent SSH session before closing an old one. The tool does not change cloud API rules.

## Personalizing your VPS

Use `sudo python3 v4.2-harden.py --modules personalize` after your original key-only SSH setup works. Choose 1 and enter your preferred username. If the script detects your existing eligible local public key, select its fingerprint; no new key generation or paste is necessary. For an already configured personal sudo user with eligible keys, it skips key and password changes. If no eligible key is found, supply the public key (.pub) from your own workstation; managed or restricted keys need separate manual review. For a new user, choose a strong unique password through Linux `passwd`. Password entry is hidden; SSH password authentication remains disabled. Open a fresh terminal as the new username using your existing private key, and confirm `sudo -k; sudo -v; sudo id -u` prompts for the new account password and returns 0. Do not copy a private key to the server.

After the second session works, keep ubuntu until TOTP is activated for the personal admin. Then verify that the personal admin can sign into the actual provider serial console with the local password and use sudo. From the personal MFA SSH session, run `sudo python3 v4.2-harden.py --modules personalize` and choose **4**: only the personal MFA admin can establish new SSH sessions, with an independent recovery timer and both positive and negative login checks. Close ubuntu sessions without killing services. Select **2** in a new personalization run to expire ubuntu and record the current boot ID. With console and snapshot recovery ready, reboot and verify services and another fresh MFA login. Select **3** only after that actual reboot to remove ubuntu. The script retains home/files, refuses account deletion without a matching expiry checkpoint from a different boot, and never removes the active administrator. Cloud-init may recreate a local user; the SSH allowlist still blocks that user's new SSH logins.

Before closing an old port, the v4.2.6 migration configures both old and new ports, checks their owners and listeners, and asks you to verify a fresh SSH login and sudo on the new port. It then offers retirement. Declining retains both ports. A new live-only firewall allow without verified boot persistence also retains the old port. Never apply a network change if SSH units are failed/inactive or if you do not have a working recovery console.

To close the old port later, select **9 → 1** from the new maintenance menu, or run `sudo python3 v4.2-harden.py --modules ssh-cleanup`. Enter the old port (usually 22). Verify the displayed retained port before answering yes. Open a second terminal and confirm the new SSH key login and sudo. A ten-minute recovery timer protects tracked changes; do not close your first terminal. The tool will only repair a recognized OpenSSH listener, add targeted host denies for new connections in supported firewalls, report IPv4/IPv6 and persistence separately, and ask you to repeat the independent login. It will not kill an unidentified service or alter cloud rules. If the old listener remains unresolved or any check is missing, it reports REVIEW.

To configure your existing firewall, choose **9 → 2**. Select 1 to view current rules, 2 to allow a custom TCP/UDP port from a CIDR, 3 to allow web ports 80/443, 0 to finish. For public web IPv4 use 0.0.0.0/0; for public IPv6 use ::/0 separately. For private admin or app access prefer a trusted source CIDR. The editor preserves other existing rules, adds allows without bypassing earlier protective rules, and does not layer UFW on OCI iptables. It cannot narrow an existing broad allow simply by adding a scoped allow. Test the service from your intended client and configure the provider's corresponding cloud ingress manually.

From your Windows PowerShell, substitute your actual VPS address and new SSH port:

```powershell
$Vps = "YOUR_VPS_ADDRESS"
$NewPort = 29872 # Example only; use your selected port
Test-NetConnection -ComputerName $Vps -Port 22 -InformationLevel Quiet
Test-NetConnection -ComputerName $Vps -Port $NewPort -InformationLevel Quiet
```

Expected: the old port returns False and the new returns True. Also open a new SSH session and verify sudo. Enter the observed result when the script asks; if not tested, select 0. If the old port still responds, investigate host and provider rules; if the new port is unreachable, select the recovery option and use the verified console as needed. A False result tests only this client/network path. Replace 22 with your actual previous port if different.

## Telegram: why you could not see the token

The old prompt did not echo characters, including pasted ones. Use menu **10** and choose **1 (masked)**. Paste the token (Windows Terminal usually Ctrl+Shift+V or right-click); stars appear. Press Enter. Press Enter at the numeric chat ID prompt for automatic pairing. Send /start and the unique pairing text to your own bot, then confirm. Esc cancels and 0 skips setup. The script now limits failed input attempts and does not interrupt the remaining modules just because you skip Telegram. If paste still fails, select method 3 and follow the private two-line credential-file directions in README. Protect the file, delete it after use, and never send the token to anyone. Telegram must accept a test message before new credentials are saved.

## After the run

```bash
sudo python3 v4.2-harden.py --status
sudo python3 v4.2-harden.py --audit-only
```

- **PASS**: the expected setting was observed by a check.
- **REVIEW / UNKNOWN / MANUAL**: investigate before claiming security or provider compliance.
- **VERIFIED**: the scoped changes passed the displayed checks. **PRESERVED**: existing settings retained, not newly changed. **OPERATOR**: you confirmed a separate action. **SKIPPED/MANUAL**: not applied. **FAILED/NOT_RUN**: failed or not reached. Check the individual evidence rows rather than treating a processed menu choice as a success.
- Each apply writes a separate root-only JSON evidence record in `/var/lib/vps-hardening/runs/`. Use `--status` for the most recent run. Sanitize host identifiers before sharing.
- Exit code **4** is review findings, not necessarily an interrupted run. Exit **5** indicates a partial or failed apply. See README for the complete exit-code and recovery explanation.

If SSH fails, don't close your existing terminal. The network recovery timer attempts to restore its tracked changes if not confirmed; use your tested provider console and snapshot if recovery is incomplete. Do not assume file backups reverse package installation, cloud rules, arbitrary native firewall state or workload changes. Report only sanitized test evidence.

## Retry only the controls that did not work

If SSH migration was already confirmed, do not repeat it. Run `sudo python3 v4.2-harden.py --modules telegram`, check the test message in Telegram, and optionally verify a fresh /help response. Then use menu 12 or `sudo python3 v4.2-harden.py --modules totp` on a recoverable lab with two verified local administrators. Read the scoped MFA and recovery steps in README first. If key+code fails, answer no; don't pretend a test worked. Keep the console ready. Use `sudo rkhunter --config-check` to inspect the scanner's invalid option privately; the tool cannot safely guess your package configuration. Retry unrelated modules using a comma-separated list rather than running all hardening again.

## TOTP enrollment file permissions

An already enrolled user's private authenticator file may be 0400 or 0600. Both are accepted if the correct owner, regular file, single link and TOTP format are verified. Never display its contents or share emergency codes. The v4.2.7 OCI incident rejected a valid secure mode. Retry only `--modules totp` with v4.2.9; keep the original fallback until activation succeeds.

## If the authenticator code is accepted but the SSH connection closes

The v4.2.8 report showed fatal PAM credential establishment denial after both factors passed. v4.2.9 corrects this specific credential-phase failure and performs a private credential preflight. Keep the current Ubuntu session and provider console open. Verify fallback and target key-only login after rollback, then retry only the TOTP module. Use the same explicit private key with IdentitiesOnly=yes and disable connection sharing. A successful TCP connection, code prompt, or accepted code is not enough: open a new shell and verify whoami and sudo id -u (0). Do not retire Ubuntu until the personal MFA login and console work. If an old managed PAM block is still active, restore the original verified recovery checkpoint through the console rather than stacking policy.


## Already hardened? Use these shortcuts

Do not rerun all hardening. Use `sudo python3 v4.2-harden.py` for the compact dashboard.

- **16 / --rotate-totp**: if the old seed, QR or emergency codes were ever shown to others, replace them privately while the tested fallback user and console still work. Verify a new login with your existing SSH key and fresh new authenticator code. Never share the enrollment terminal output. This workflow intentionally refuses rotation after sole-admin access is enabled.
- **13 / --retire-default-account**: log in as the personal administrator, test its serial-console password + sudo and verify a snapshot. The wizard keeps working personal MFA unchanged; if only Ubuntu owns supported managed MFA, it safely transfers enforcement to a separate personal enrollment. Type `REMOVE ubuntu` to confirm account removal. In one run it restricts SSH, expires the default account and removes it only after verified independent login and process/identity checks. No forced logout, home deletion, or automatic reboot. Post-removal reboot and cloud-init verification remain manual. Advanced staged options remain available if you prefer reboot verification before deletion. Never share an authenticator enrollment; if previously exposed, stop and resolve it separately.
- **14 / --modules health**: reuse your verified private Telegram bot, confirm the color-coded report (green observed OK, orange review/warning/unknown, red critical and gray information) and choose a schedule (08:00 by default on the VPS clock). Run `sudo systemctl start vps-hardening-health.service` once after apply and check Telegram and the service journal. No full scans or package/network changes occur during daily reporting. Use `sudo systemctl list-timers vps-hardening-health.timer --all` to see the next trigger.
- **15 / --health-report**: preview the local health/security snapshot without Telegram delivery. Review/unknown findings use exit code 4, not a crash. View full JSON with `--report-format json`.
- If a bot's token/chat changes, rerun health setup to verify the destination. Pause the scheduled report with `sudo systemctl disable --now vps-hardening-health.timer`.

Each module explains why the security control matters after showing its result. An unverified or skipped result never claims the control was applied. Keep local console access and backups. Use `--verbose` on apply or `--status` afterward for full implementation evidence. Share only sanitized status summaries, never a complete enrollment or credential transcript.
