# VPS Guard

**Multi-cloud Linux security hardening, monitoring and verification.**

[![CI](https://github.com/nrikmoh/vps-hardening/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/nrikmoh/vps-hardening/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Linux-orange)
![Status](https://img.shields.io/badge/Status-Release%20Candidate-yellow)

VPS Guard is a defensive cybersecurity engineering project designed to secure Linux cloud servers through guided hardening, implementation verification and continuous monitoring.

## Features

| Security control | Purpose |
| --- | --- |
| SSH hardening | Reduce unauthorized access |
| SSH key + TOTP | Enforce two-factor authentication |
| Account personalization | Secure default administrator retirement |
| Firewall management | Restrict network exposure |
| Kernel hardening | Reduce operating system attack surfaces |
| Fail2ban | Mitigate brute-force attempts |
| Automatic updates | Reduce known vulnerabilities |
| AppArmor and auditd | Confinement and security auditing |
| WireGuard | Encrypted VPN connectivity |
| Telegram monitoring | Daily health and security reports |
| Recovery checkpoints | Reduce lockout risk |

## Quick start

Download and verify the current release candidate:

    mkdir -p ~/vps-guard &&
    cd ~/vps-guard &&
    curl -fLO https://github.com/nrikmoh/vps-hardening/releases/download/v4.3.1-rc.1/v4.2-harden.py &&
    curl -fLO https://github.com/nrikmoh/vps-hardening/releases/download/v4.3.1-rc.1/SHA256SUMS &&
    sha256sum -c SHA256SUMS

Preview the configuration:

    python3 v4.2-harden.py --dry-run

After verifying your recovery console and backup, launch the interactive menu:

    sudo python3 v4.2-harden.py

## Cloud provider coverage

| Provider | Status |
| --- | --- |
| Oracle Cloud Infrastructure | Primary target; operator-tested on Ubuntu 24.04 |
| AWS EC2 | Provider-aware guidance; validation pending |
| Microsoft Azure | Provider-aware guidance; validation pending |
| Google Cloud | Provider-aware guidance; validation pending |
| Other VPS providers | Provider-specific or generic guidance |

## Security engineering approach

- Read-only planning and auditing.
- Independent SSH connectivity verification.
- Configuration backups and guarded recovery.
- Explicit implementation verification.
- Regression testing and continuous integration.
- No automatic cloud IAM or cloud firewall API changes.

## Documentation

- [Beginner guide](docs/BEGINNER-GUIDE.md)
- [Operations reference](docs/OPERATIONS.md)
- [Validation methodology](docs/VALIDATION.md)
- [OCI validation](docs/OCI-VALIDATION.md)
- [Regression test results](docs/TEST-RESULTS.txt)
- [Historical comparison](docs/COMPARISON.md)
- [Changelog](CHANGELOG.md)

## Development

    python3 -m unittest discover -s tests -v

CI tests Python 3.8, 3.10 and 3.12.

## Project status

Active development. SSH key + TOTP authentication and default account
retirement have been demonstrated on OCI.

Automated WireGuard forwarding and full multi-cloud validation remain pending.

This project is not a compliance certification or a guarantee against compromise.

---
Developed by Moh | Cybersecurity portfolio project
