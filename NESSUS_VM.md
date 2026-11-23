# Nessus on D: through an Ubuntu VM

The approved configuration uses Ubuntu Server 24.04 LTS in VirtualBox. The browser dashboard runs on Windows; a Linux desktop is unnecessary for scanner operation.

## Configuration

| Setting | Value |
| --- | --- |
| VM name | IA-Nessus-Ubuntu24 |
| VM files | `D:\IA-Lab\VMs\IA-Nessus-Ubuntu24` |
| System and scanner disk | `nessus-system.vdi`, dynamically allocated, 60 GB capacity |
| RAM / CPU | 8 GB / 4 virtual CPUs |
| Initial network | VirtualBox NAT for downloads; local-only management port forwards |
| Dashboard after installation | `https://localhost:8844` forwards to guest port 8834 |
| Linux SSH access | `iaadmin@127.0.0.1`, port 2224, dedicated SSH key |
| SSH key directory | `D:\IA-Lab\Secrets\nessus-vm`, restricted to the Windows owner and SYSTEM |

Ubuntu and Nessus files inside this VM, including `/opt/nessus/var/nessus` plugin and assessment data, occupy the VDI on D:. VirtualBox still stores a small registration record in the Windows user profile. The dynamic disk's 60 GB capacity is a maximum; it grows as data is stored.

The official Ubuntu cloud disk is verified against Canonical's SHA256SUMS, cloned into an independent VDI, then configured using a local cloud-init seed ISO. The dedicated Linux administrator accepts the generated SSH key; password login is not initially enabled. No private key is put in the seed ISO or repository.

## Manage the VM

Run from this project folder in PowerShell:

```powershell
& .\scripts\nessus_vm.ps1 -Action Status
& .\scripts\nessus_vm.ps1 -Action Start
& .\scripts\nessus_vm.ps1 -Action SSH
& .\scripts\nessus_vm.ps1 -Action Stop
```

Stop sends a normal shutdown request. Wait until VirtualBox reports the VM powered off before moving or copying its disk.

For an optional Linux console password, connect through SSH, then run `sudo passwd iaadmin` and enter the chosen password directly in the terminal.

## Activation and future lab connectivity

After the Nessus service is installed and verified, open the VM dashboard and complete the license and administrator-account setup yourself. A browser certificate warning may appear because Nessus initially uses its own certificate. No activation code or Nessus administrator password is stored by the provisioning scripts.

The original Windows Nessus installation is separate and uses port 8834. It does not become D:-backed by creating this VM. Use the VM URL on port 8844 for the new scanner.

NAT is the initial download/management configuration. Add the dedicated isolated lab interface before assessments; NAT can affect scanner checks. No lab-target scan is part of VM provisioning.

## References

- [Official Ubuntu Server 24.04 cloud images](https://cloud-images.ubuntu.com/releases/noble/release/)
- [Cloud-init NoCloud configuration](https://docs.cloud-init.io/en/latest/reference/datasources/nocloud.html)
- [Nessus supported operating systems](https://docs.tenable.com/nessus/Content/SoftwareRequirements.htm)
- [Nessus VM and resource requirements](https://docs.tenable.com/nessus/Content/HardwareRequirements.htm)

Actual provisioning and validation outcomes are recorded in `INSTALLATION_STATUS.md`.

## Recover a failed plugin download

On 7 November 2026 the initial plugin download failed. The guest backend log reported `Network error while receiving data`; the guest still had approximately 55 GiB free and DNS/HTTPS connectivity to the plugin host worked at diagnosis time. A command-line plugin-only retry refreshed the license information and completed successfully (exit 0, `Nessus Plugins: Complete`). Installed feed: `202611060731`. This finding does not identify the underlying cause of the interrupted network connection.

The dashboard initially retained `download-failed` while Nessus was reloading the new plugins. A service restart cleared that state to `loading`, but the log confirmed it interrupted compilation and required a fresh rebuild. Avoid further restarts while compilation is active.

To retry a failed download from this project folder while the VM is running:

```powershell
& .\scripts\update_nessus_plugins.ps1
```

Allow the running update to finish before starting another one. This command preserves the scanner registration and administrator account. After a successful download, Nessus may still need to compile plugins before it can scan.

Verified outcome: Ubuntu 24.04.5 LTS booted, the root filesystem expanded, Nessus 10.12.6 was installed, `nessusd` is active and enabled at boot, and the forwarded dashboard returned HTTPS 200. Approximately 55 GiB remained available inside the VM. Initial scanner status was `loading`; user activation and plugin setup remain pending.

Latest verification (7 November 2026): the user completed activation and changed the temporary password. Plugin feed `202611060731` installed successfully after a network-download retry. The core service log confirmed `Plugins rebuilt successfully` and then `Nessus is ready` at 03:16 Asia/Karachi. Guest free space was approximately 43 GiB after compilation. The public status endpoint still reports `loading` at `100`, so dashboard readiness is not yet confirmed.

## Recover from a stale PID file

On 23 November 2026, after the VM had been hard powered off by GNS3 Stop, `nessusd` failed at boot with `Exiting: service is already running as process 745`. No Nessus process was running; `/opt/nessus/var/nessus/nessusd.pid` was left over from 14 November. To recover, connect with `.\scripts\nessus_vm.ps1 -Action SSH`, then:

```bash
pgrep -a nessus || sudo rm -f /opt/nessus/var/nessus/nessusd.pid
sudo systemctl restart nessusd
```

Only delete the file when `pgrep` shows no Nessus process. After the restart, Nessus recompiles its plugins (`engine_status` `plugins-compiling`) before it can scan; do not restart it again while that runs. To avoid this, shut the guest down with `sudo poweroff` before stopping it in GNS3.

The VM's management networking is now documented in [LAB_TOPOLOGY.md](LAB_TOPOLOGY.md): adapter 1 NAT with the 8844/2224 forwards, adapter 2 host-only `192.168.56.10`.
