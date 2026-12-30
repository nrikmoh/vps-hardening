# WireGuard gateway and client maintenance

> v4.3.2 stabilization candidate. The new code has local mocked regression evidence, not a completed live OCI or multi-cloud acceptance test. Use a disposable lab VM first, keep a tested provider console, a restorable snapshot and an independent SSH session.

## Supported automatic path

The automatic IPv4 gateway uses one existing, enabled and active `netfilter-persistent` service and a raw default-deny iptables configuration containing the IPv4 filter and NAT tables. A single conventional IPv4 default route, a non-overlapping RFC1918 VPN subnet and a simple VPS Guard generated `wgN.conf` are required. Active UFW, Docker/Tailscale detection, arbitrary FORWARD/POSTROUTING policies, other WireGuard interfaces, custom hooks or peer options, and mismatched live/saved configuration are deliberately refused rather than guessed. Custom and IPv6 gateway policy, cloud ACLs, routing, IAM, and provider security rules remain manual. The script does not modify IPv6 rules or route IPv6 through the tunnel. A mobile IPv6 connection may bypass this IPv4 tunnel; do not treat this as complete traffic privacy.

## Existing VPS

From the personal administrator account, download and verify the candidate from its published release once available. Run only the relevant module:

    sudo python3 v4.2-harden.py --modules wireguard

Or select menu **18**, then approve the experimental lab module. Existing simple active configurations are inspected before showing:

1. Verify/repair firewall and persistence.
2. Add a device using its public key.
3. Revoke one selected peer (typed confirmation).
4. List peers (local tunnel address and short public-key suffix).
0. Back.

Option 1 retains the running listen port, server key, peer membership, SSH rules and website firewall chains. It can remove the precise historic VPS Guard hook pair, duplicate broad legacy tunnel rules and duplicate exact NAT rules. It inserts only scoped outbound and stateful return rules before a terminal rejection, excludes IPv4 link-local destinations and verifies both runtime order and the targeted saved file. It updates the existing rules.v4 rather than saving transient Fail2ban or website chains. A valid existing UDP rule already above the rejection is retained. The operator can enter an obsolete UDP port (or 0 to leave other ports alone); the script refuses to retire a locally bound UDP port and removes only exact unrestricted IPv4 allow rules after explicit approval. It does not infer whether other workloads will need that port in future.

The repair does not change the running WireGuard port or restart the service. Custom/native firewall configurations and an inactive existing tunnel are preserved for manual reconciliation. Do not make concurrent firewall or WireGuard edits during a run; the per-operation xtables lock is not a multi-command transaction. Configuration backups and exact inverse rule operations provide best-effort rollback, not an independent timed VPN rollback or complete VM recovery. A failed or missing client test is REVIEW; working local rules are retained for diagnosis. Actual reboot persistence and external reachability are separate acceptance gates.

## Create a new simple gateway

Use the same module when no existing configuration/interface is present. Choose the private subnet, UDP port and interface; confirm the provider firewall, routes and recovery prerequisites. The script generates a private server key stored only in the root-private configuration, uses a conservative 1420 MTU for a new interface, and starts the unit only after checking the proposed persistent rules. Existing MTU is not changed. A source address or link MTU outside these assumptions requires independent review. Add a phone peer during setup or later. No client private key is generated or transferred by the server.

## Phone setup

In the WireGuard app, create a tunnel and generate the key locally. On the VPS, choose **Add device** and paste only the client's public key. The script allocates an unused IPv4 /32, verifies live and persistent membership, and displays the server's public key and port. In the phone app enter the allocated client address, DNS (for example 1.1.1.1), and the server peer using its public key, public IPv4 or DNS endpoint and the actual port. For an IPv4 full tunnel use AllowedIPs 0.0.0.0/0 and, if needed, PersistentKeepalive 25. Keep private keys on their respective devices. Each device needs its own key and address. For revocation choose the exact peer and confirm its address; the old device must no longer establish a fresh handshake. The existing server key and other peers are unchanged.

## Verify actual connectivity

On the phone reconnect, open a website and confirm the observed public IPv4 matches the VPS. The wizard requires explicit operator confirmation, a recent configured-peer handshake and increasing RX and TX counters between the before/after snapshots. Handshake alone does not establish routing, DNS, or usable internet. If the check remains REVIEW, retry independently or inspect the following without printing keys:

    sudo wg show wg0 listen-port
    sudo wg show wg0 latest-handshakes
    sudo wg show wg0 transfer
    sudo iptables -L INPUT -n -v --line-numbers
    sudo iptables -L FORWARD -n -v --line-numbers
    sudo iptables -t nat -L POSTROUTING -n -v --line-numbers
    sudo grep -nE '^-A (INPUT|FORWARD|POSTROUTING)' /etc/iptables/rules.v4
    sudo systemctl is-enabled wg-quick@wg0 netfilter-persistent
    sysctl net.ipv4.ip_forward

Avoid sharing full wg0.conf or private keys. For established tunnels with intermittent data, investigate MTU, client IPv6/DNS and upstream routing separately; do not regenerate keys as a diagnostic.

## Daily report

After updating the script rerun the health setup to refresh the installed root-owned agent:

    sudo python3 v4.2-harden.py --modules health
    sudo python3 v4.2-harden.py --health-report
    sudo systemctl start vps-hardening-health.service

The report adds aggregate IPv4 UDP-rule, forwarding-order, NAT, boot-persistence and forwarding-sysctl observations alongside the existing handshake summary. Missing, mismatched or custom conditions are WARN/REVIEW; green means only the stated scoped policy was observed, not that external connectivity or reboot has been demonstrated. No peer keys, tunnel addresses, listen ports or raw rules are included in Telegram report details.

## Acceptance checklist before a stable release

- [ ] GitHub Python 3.8/3.10/3.12 CI passes with the normal PAM and systemd checks.
- [ ] Existing OCI lab: reproduce old port mismatch (55251 listener / 51820 saved allow), legacy reject-before-allow and duplicate rules. Run repair; verify only intended changes.
- [ ] Confirm website TCP 80/443, SSH key + TOTP, old SSH port closure, and provider console still work.
- [ ] Confirm phone internet, correct IPv4 egress and bidirectional counter growth.
- [ ] Run repair twice; verify no duplicate rules and no key/peer regeneration.
- [ ] Add and revoke a second device; confirm fresh authentication succeeds/fails appropriately; retain the first peer.
- [ ] Verify reboot, re-open phone tunnel, inspect firewall order and saved/runtime port, confirm SSH MFA and website again.
- [ ] Fresh disposable OCI Ubuntu 24.04: perform new setup, same external tests and reboot; document sanitized evidence.
- [ ] Simulate rejected persistent rules, interruption and command failure on VM; inspect backups/rollback.
- [ ] Run daily report and verify delivery to the intended private Telegram chat; never expose tokens/secrets.
- [ ] Validate any additional provider and OS before expanding support claims. UFW integration and native/custom nftables gateway are manual in this candidate.
