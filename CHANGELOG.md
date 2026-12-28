# Changelog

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
