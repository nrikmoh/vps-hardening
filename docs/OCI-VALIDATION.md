# OCI initial validation — v4.2.1 RC1

User-reported authorized test VM, Ubuntu 24.04.5 LTS x86_64 on Oracle Cloud Infrastructure, 28 December 2026. This is sanitized observed evidence, not a certification, independent audit or validation of v4.2.2. No addresses, credentials, usernames, keys or raw logs are included.

| Control | Observed result | Qualification |
| --- | --- | --- |
| CI | 6 successful checks on Python 3.8, 3.10, 3.12 | v4.2.1, not new release |
| Provider discovery | OCI via cloud-init cloud-id | observed |
| Guided menu | 13 selected entries processed in one run | includes skip/failure/guidance |
| SSH | Operator confirmed separate login and network checkpoint committed; password, root and empty-password auth checks passed | recovery failure case and reboot not tested |
| Kernel | 10 supported sysctl values verified by module; four audited values passed | observed |
| Host firewall | raw iptables policy retained with REVIEW | exact legacy-rule cleanup, IPv6, persistence and cloud rules pending |
| Fail2ban | active; sshd jail responding; zero attempts/bans observed | actual ban test pending |
| AppArmor | active; existing enforcement retained | workload-specific profiles pending |
| Security updates | timer enabled | effective update origins and reboot persistence pending |
| Auditd | active, 48 rules loaded; audit status enabled, lost 0, backlog 0 | observed at one time |
| WireGuard | service active and interface reported up | independent peer handshake and route tests pending |
| Telegram | verification failed; token not saved in trial | credential handling fix in next version; no token included |
| LUKS | creation prompt declined | not validated |
| TOTP | guidance only | not validated |
| Rootkit / Lynis | scheduled | scan findings not collected |

No external cloud firewall or IAM policy was automatically validated. User should review admin source CIDRs, remove only obsolete access paths after fresh-login verification and never share private keys or bot tokens. New v4.2.2 personalization and cleanup controls are not live-qualified. Complete VALIDATION.md before a stable release.


## Reported v4.2.5 incident — supersedes earlier successes for migration

The user reported a fresh OCI Ubuntu 24.04.5 x86_64 port migration failing prior to independent login. Recovery returned two generic systemctl errors; the original TCP/22 listener remained but the systemd socket was failed, service inactive, and /run/sshd missing. External TCP/22 and the new port both tested reachable, but the new listener was not visible locally. Remote SSH authentication was not established by those checks. v4.2.6 is intended to prevent this workflow and improve recovery diagnostics, but no live acceptance of the correction has been performed.

## Reported v4.2.6 OCI trial — sanitized evidence

Ubuntu 24.04.5 x86_64: operator confirmed fresh login on TCP/29872, old TCP/22 absent locally, old-port host denies and IPv4/IPv6 persistence verified, network checkpoint committed. The external port test was not performed during this run; boot persistence was not tested by reboot. Personal administrator, several baseline controls and auditd verified in the supplied report. Totals: VERIFIED=8, PRESERVED=1, REVIEW=6, MANUAL=2, FAILED=2, NOT_RUN=3. Telegram getMe passed; sendMessage returned HTTP 400, exact error not retained. TOTP guidance-only (no implementation), rkhunter config-check exit 1, leaving Lynis/secrets/AIDE not run. v4.2.7 is the corrective candidate, not yet live-tested.

## Reported v4.2.7 TOTP enrollment incident

OCI Ubuntu 24.04.5: authenticator CLI accepted saving the enrollment; the exact-0600 pre-activation metadata check rejected it. No SSH MFA activation was confirmed. Mode 0400 is a legitimate upstream result, but the user's exact stat output remains pending. v4.2.8 accepts both secure modes and adds staged exclusive SSH access and Ubuntu retirement after verified MFA/console/reboot. New live acceptance is pending.

## Reported v4.2.8 TOTP credential failure

OCI Ubuntu 24.04.5: correct personal administrator key reached partial publickey authentication and the correct authenticator code was accepted twice. The server then terminated each login with fatal PAM credential establishment permission denial. No successful MFA shell or sudo was observed. Fail2ban showed no bans; NTP was synchronized. SSH service later reloaded, but successful post-rollback access is not established by reload alone. v4.2.9 corrects the credential dispatch and preflights it before activation. Actual positive shell, negative key-only, recovery and reboot tests remain required.


## Reported v4.2.9 OCI acceptance (sanitized)

On a fresh OCI Ubuntu 24.04.5 VPS, the supplied run report shows 22/22 selections processed. Operator-confirmed SSH key + TOTP shell/sudo succeeded after native PAM credential preflight; key-only access for personal admin refused and fallback key-only recovery login retained. Telegram API getMe/sendMessage and private receipt were confirmed, and the optional read-only bot responded to /help. Auditd, Fail2ban, updates and AppArmor observed, while rootkit configuration check and secrets setup failed, AIDE baseline initialization declined, other controls require review. No end-to-end all-module success claimed. The original Ubuntu account was still active. No credentials, raw enrollment transcript or private endpoints are retained here. The next candidate adds one-stage retirement and consent-bound daily monitoring; verify actual service delivery, reboot and account removal on a recoverable lab.

## Reported v4.3.0 OCI acceptance (sanitized)

Ubuntu 24.04.5 x86_64: the operator confirmed SSH key + TOTP shell and sudo on the personal administrator, managed exclusive SSH policy, negative old-account login, account expiration, reboot and local account removal. Read-only getent found the personal account and no Ubuntu account. After reboot, no failed systemd units; SSH, Fail2ban and daily health timer active. Manual health service start returned success/exit 0; unattended scheduled delivery not yet independently confirmed here. Rkhunter config-check initially rejected quoted WEB_CMD /bin/false; manual exact quote removal returned exit 0 and weekly scanner job setup VERIFIED (scan findings not assessed). Age available; SOPS package unavailable in configured repositories. Audit: 24/29 pass; review legacy IPv4 TCP/22 allow, raw host firewall, WireGuard, /dev/shm noexec; provider IAM/firewall manual. No local TCP/22 listener. External reachability not verified in this transcript. No credentials, identifying addresses or raw logs retained here. v4.3.1 one-run workflow and formatted report still require separate live acceptance.
