# pfSense firewall VM

The official Netgate v1.2 AMD64 ISO installer was provided by the user through the Netgate Store download workflow.

## Installer verification

- Original file: `C:\Users\ahmed\Downloads\netgate-installer-v1.2-RELEASE-amd64.iso.gz`
- Verified SHA256: `184514fe7df0d339362c1e33fa051c464577a450528759b343ade894c7c57955`
- Checksum source: [Netgate installer checksums](https://www.netgate.com/hubfs/pfSense-plus-installer-checksums.txt)
- Verified compressed copy and extracted ISO: `D:\IA-Lab\Installers\pfSense`
- The original user download was preserved.

## VM configuration

| Setting | Value |
| --- | --- |
| Name | IA-pfSense |
| VM folder | `D:\IA-Lab\VMs\IA-pfSense` |
| Disk | `pfsense-system.vdi`, 32 GB dynamic allocation |
| Resources | 2 virtual CPUs, 2 GB RAM |
| WAN | em0, VirtualBox NAT, IPv4 DHCP |
| LAN | em1, internal VirtualBox network `IA-LAB` |
| Initial LAN address | 192.168.1.1/24 |
| Initial LAN DHCP range | 192.168.1.100-192.168.1.199 |
| Selected OS | pfSense Community Edition 2.9.0, current stable in the installer |
| Disk layout | UFS / GPT |

The installer was explicitly pointed at its sole `ada0` 32 GB VBOX HARDDISK, backed by the newly created VDI on D:. No physical Windows disk is passed through to this VM.

The LAN is internal to VirtualBox. The Windows browser does not yet have a verified route to the firewall web interface. Do not confuse the guest LAN address with a reachable home-router address; management access and segmentation are part of the next lab network configuration stage.

## Start and stop

Open VirtualBox, select `IA-pfSense`, then choose Start / Show for the console. For a normal shutdown use the guest console's shutdown option or VirtualBox's ACPI shutdown request. Avoid abruptly powering off during installation or disk activity.

## Installation status

Installation completed on 7 November 2026. All 179 support packages and post-install configuration completed successfully. The installer ISO is ejected (`SATA-1-0=emptydrive`), and the VM booted from its D:-backed disk to the pfSense console menu.

Verified console: `pfSense 2.9.0-RELEASE amd64 20261105-2000`, `Bootup complete`; WAN em0 obtained `10.0.2.15/24` through VirtualBox NAT, and LAN em1 is `192.168.1.1/24` on internal `IA-LAB`. The VM is running. Web management access from Windows and end-to-end lab traffic have not yet been configured or tested.

Removing the installer ISO before its reboot completed caused the live installer to report pager read errors. After installation had already completed, a VM reset booted the installed disk successfully; its filesystem check reported clean. No reinstall was needed.
