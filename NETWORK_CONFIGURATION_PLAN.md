# Pending lab network configuration

Prepared on 7 November 2026. Applying this plan was rejected by automatic approval review pending explicit authorization for the security changes. No guest network bootstrap has been executed.

## Scope

Only the dedicated IA-pfSense firewall VM and project lab guests are in scope. No physical router, Wi-Fi configuration, Windows firewall, or existing Mininet VM changes are proposed.

- Preserve pfSense WAN em0 as VirtualBox NAT for firewall updates.
- Change the internal target LAN em1 from 192.168.1.1/24 to 10.77.20.1/24, with DHCP 10.77.20.100-199. Metasploitable remains on internal IA-LAB.
- Add em2 on the existing VirtualBox host-only network. Assign pfSense 192.168.56.2/24; Windows already uses 192.168.56.1/24.
- Permit Windows 192.168.56.1 to pfSense HTTPS 443, SSH 22, and ICMP. Enable key-only SSH and replace the fresh firewall's default admin password with a random password held in an owner/SYSTEM-protected file on D:. Existing Nessus credentials are not changed.
- Replace the default LAN allow-all rule and LAN anti-lockout exception with explicit rules. Allow the Nessus scanner, planned at 192.168.56.10, to initiate connections to the target subnet. Permit Windows HTTP and ping to targets through the firewall when a client route is available.
- Allow target ping to the firewall LAN address and DHCP. Block and log other target-initiated routed traffic, including management and Internet access. Stateful replies to permitted scanner connections remain allowed.
- Back up the original pfSense configuration inside the VM before writing changes. Retain local console access for rollback if management access fails.

## Verification after approval

Confirm dashboard HTTPS and SSH key access from Windows, applied interface addresses and active firewall rules, target DHCP/boot, scanner-to-target connectivity, and logged blocking of target-to-management/Internet probes. Do not infer a successful block merely from a timeout; correlate firewall logs or counters.

The bootstrap source is `scripts/pfsense_lab_setup.php`; credential creation is `scripts/prepare_pfsense_bootstrap.py`. A private bootstrap ISO has been generated under `D:\IA-Lab\Secrets\pfsense-vm`; it has not been executed. Because the source was subsequently cleaned up, rebuild the private ISO from the reviewed source while reusing the already generated credentials before applying it.
