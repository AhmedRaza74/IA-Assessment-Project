# Isolated assessment lab topology

Verified on 23 November 2026. The lab is a hybrid: VirtualBox provides the management networks (NAT and host-only), and the GNS3 project `IA-Project` provides the isolated target segment.

## Topology

```mermaid
flowchart LR
  WAN[VirtualBox NAT<br/>10.0.2.0/24]
  HO[VirtualBox host-only network<br/>192.168.56.0/24]
  HOST[Windows host<br/>192.168.56.1]
  FW[pfSense CE 2.9.0<br/>em0 WAN: 10.0.2.15 DHCP<br/>em2 LAN: 192.168.56.2<br/>em1 TARGETS: 10.77.20.1]
  NS[Nessus Ubuntu VM<br/>enp0s3 NAT: 10.0.2.15<br/>enp0s8: 192.168.56.10<br/>route 10.77.20.0/24 via 192.168.56.2]
  SW[GNS3 Switch1<br/>local compute]
  MS[Metasploitable 2<br/>10.77.20.100]

  WAN --- FW
  WAN --- NS
  HO --- HOST
  HO --- NS
  HO --- FW
  FW -- em1 --- SW
  SW --- MS
```

## VirtualBox adapter mapping

| VM | Adapter | Attachment | Managed by |
| --- | --- | --- | --- |
| IA-Nessus-Ubuntu24 | 1 (`enp0s3`) | NAT; forwards `127.0.0.1:8844 → 8834` (Nessus) and `127.0.0.1:2224 → 22` (SSH) | VirtualBox |
| IA-Nessus-Ubuntu24 | 2 (`enp0s8`) | Host-only `VirtualBox Host-Only Ethernet Adapter` | VirtualBox |
| IA-pfSense | 1 (`em0`, WAN) | NAT | VirtualBox |
| IA-pfSense | 2 (`em1`, TARGETS) | GNS3 UDP tunnel → Switch1 | GNS3 |
| IA-pfSense | 3 (`em2`, LAN/management) | Host-only `VirtualBox Host-Only Ethernet Adapter` | VirtualBox |
| IA-Metasploitable2 | 1 (`eth0`) | GNS3 UDP tunnel → Switch1 | GNS3 |

## GNS3 project

- Project file: `D:\IA-Lab\GNS3\projects\IA-Project\IA-Project.gns3`.
- Nodes: `IA-pfSense-1`, `IA-Metasploitable2-1`, `IA-Nessus-Ubuntu24-1` (VirtualBox, local compute) and `Switch1` (Ethernet switch, local compute).
- Links: `Switch1` port 0 ↔ Metasploitable adapter 0; `Switch1` port 1 ↔ pfSense adapter 1 (`em1`). The Nessus node has no GNS3 link.
- On every VirtualBox node, **"Allow GNS3 to use any configured VirtualBox adapter" is off**. With it on, GNS3 converts all adapters, including NAT and host-only, to UDP tunnels and the existing port forwards stop working.

### Why the management network is not in GNS3

An earlier version bridged a GNS3 Cloud node to the Windows host-only adapter (`Ethernet 2`) through Npcap, and a `TARGETS-SW` switch ran on the GNS3 VM compute. In that setup Nessus got "Destination Host Unreachable" for `192.168.56.1`, and the project failed to open on the GNS3 VM compute (`POST /projects`). Windows does not pass frames injected by Npcap into its own adapter up to its network stack. Leaving management on VirtualBox's own host-only and NAT attachments avoided both problems.

## Verification (23 November 2026)

- pfSense console: WAN em0 `10.0.2.15/24`, LAN em2 `192.168.56.2/24`, TARGETS em1 `10.77.20.1/24`.
- Windows → Nessus `192.168.56.10`: ping succeeds.
- Nessus → `192.168.56.1` and `192.168.56.2`: ARP entries reachable. ICMP to `192.168.56.1` gets no reply because Windows Firewall blocks it. ICMP to `192.168.56.2` also gets no reply, because no em2 rule allows ping to pfSense (see the rule table below).
- Nessus → `10.77.20.1`: ping succeeds.
- Nessus → Metasploitable `10.77.20.100`: ping succeeds, TTL 63 (routed through pfSense). TCP 21, 22, 23, 25, 80 and 5900 accept connections.
- Metasploitable `eth0`: `10.77.20.100/24`.
- SSH to the Nessus VM through `127.0.0.1:2224` works.

## pfSense rules (read with `pfctl -sr`, 24 November 2026)

| Interface | Rule | Effect |
| --- | --- | --- |
| em1 TARGETS | Pass UDP 68 → 67 to broadcast / `10.77.20.1` | Targets can get DHCP leases |
| em1 TARGETS | Pass (logged) ICMP echo request from TARGETS net to `10.77.20.1` | Targets can ping their gateway only |
| em1 TARGETS | **Block drop in log quick, "Block other target traffic"** (tracker `1794039110`, IPv4 and IPv6) | Every other target-initiated packet is dropped and logged |
| em2 LAN | Pass TCP to `(em2)` ports 443 and 80 | pfSense web UI from the management network |
| em2 LAN | Pass from `192.168.56.10` to TARGETS net | Only the Nessus scanner can start connections to targets |
| em1, em2 | Antispoofing blocks | Drop packets with a source address that does not belong on the interface |

No rule allows SSH to pfSense (TCP 22 is closed from Windows), and Windows `192.168.56.1` has no rule to reach the targets.

## Isolation verification (24 November 2026)

Tests were run from the Metasploitable shell (`msfadmin`), then matched against `/var/log/filter.log` on pfSense.

| Test from Metasploitable `10.77.20.100` | Result on target | pfSense log |
| --- | --- | --- |
| Ping `10.77.20.1` (gateway) | Reply | 1 × **pass**, ICMP, rule `1794038875` |
| Ping `192.168.56.10` (Nessus) | No reply | 2 × **block**, ICMP, rule `1794039110` |
| Ping `192.168.56.1` (Windows host) | No reply | 2 × **block**, ICMP, rule `1794039110` |
| Ping `192.168.56.2` (pfSense LAN) | No reply | 2 × **block**, ICMP, rule `1794039110` |
| Ping `8.8.8.8` (Internet) | No reply | 2 × **block**, ICMP, rule `1794039110` |
| TCP `192.168.56.10:22` and `:8834` | Fail | 4 × **block**, TCP, rule `1794039110` |
| TCP `192.168.56.2:443` | Fail | 2 × **block**, TCP, rule `1794039110` |
| TCP `1.1.1.1:443` (Internet) | Fail | 2 × **block**, TCP, rule `1794039110` |

Every failed attempt has a matching block entry on em1 from the "Block other target traffic" rule, so the failures are enforced by the firewall and are not just timeouts. Target-initiated traffic to the management network and the Internet is blocked; scanner-initiated traffic from Nessus to the targets is allowed (see the scan results).

From Windows: `https://192.168.56.2` (pfSense web UI) returns HTTP 200. Windows has no route to `10.77.20.0/24` through the lab (its default route goes to the home router), and TCP to `10.77.20.100:80` fails. An earlier failed web UI check on 23 November was most likely made before pfSense had finished booting.

## Known gaps

- pfSense SSH is not enabled; management is by console and web UI only.
- These tests covered IPv4 ICMP and TCP from one target host. UDP (for example DNS to the Internet) was not tested separately; it falls under the same block-all rule.

## Start and stop

1. Open `IA-Project` in GNS3 and start all nodes. Start pfSense first if possible, so Metasploitable gets its DHCP lease.
2. To stop, shut each guest down from inside first (Nessus: `sudo poweroff`; pfSense: console option 6; Metasploitable: `sudo poweroff`), then use GNS3 Stop. GNS3 Stop is a hard power-off, which left a stale Nessus PID file once (see [NESSUS_VM.md](NESSUS_VM.md)).

Keep the target network isolated from the home network and public interfaces.
