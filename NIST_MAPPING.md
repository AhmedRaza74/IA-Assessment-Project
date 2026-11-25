# NIST CSF 2.0 mapping review

Reviewed on 24 November 2026 for the Metasploitable 2 scans (7 and 24 November). The mappings live in [risk_analysis.py](risk_analysis.py) (`PROFILES`, `PLUGIN_PROFILES`).

Reference: NIST (2024). *The NIST Cybersecurity Framework (CSF) 2.0*. NIST CSWP 29. https://doi.org/10.6028/NIST.CSWP.29

## Approach

- Each finding is mapped to the CSF 2.0 **subcategories** that describe the outcome its remediation supports. Categories alone (for example `PR.PS`) were too broad to be useful.
- Every Low-or-higher finding was mapped individually by plugin ID after reading its Nessus synopsis and plugin output. Plugins that were not reviewed fall back to a keyword rule on the title, and the dashboard and report label that basis.
- **ID.RA-01** (vulnerabilities in assets are identified, validated, and recorded) applies to every scanner finding, because the scan itself is that activity. It is stated once in the report rather than repeated per finding.
- Informational findings map to **ID.AM-02** (inventories of software, services, and systems are maintained), because they describe the host and its services rather than a weakness.
- These are suggestions to guide remediation review. They are not a control mapping or a compliance assessment.

## What changed from the first version

The first version used keywords in the finding title and returned categories only. Review against the evidence found these problems:

| Finding | Old suggestion | Problem | New mapping |
| --- | --- | --- | --- |
| Bind Shell Backdoor Detection (51988) | PR.AA, PR.PS | Matched "backdoor" to authentication. The evidence is an unauthenticated root shell on 1524/tcp, a possible compromise rather than a login weakness | DE.AE-02, DE.CM-09, PR.PS-05, PR.IR-01 |
| NFS Shares World Readable (42256) | ID.RA, DE.CM, PR.PS | Matched "nfs" to a generic exposed-service rule. The issue is access permissions on shared data | PR.AA-05, PR.DS-01 |
| ISC BIND DoS (136769, 136808, 139915) | ID.RA, DE.CM, PR.PS | Monitoring does not fix a vulnerable version; the remediation is patching | PR.PS-02 |
| HTTP TRACE / TRACK Methods Allowed (11213) | ID.RA, DE.CM | Fell through to the default rule; it is a configuration hardening issue | PR.PS-01 |
| SMB Signing not required (57608) | ID.RA, DE.CM, PR.PS | Signing protects message integrity in transit | PR.DS-02, PR.PS-01 |
| SSL certificate findings (51192, 15901, 45411, 57582) | PR.DS, PR.PS | Certificates authenticate the service; the issue is not only encryption strength | PR.DS-02, PR.AA-03 |
| Debian OpenSSL RNG (32314, 32321) | PR.DS, PR.PS | Weak keys are also a credential/key-management problem; keys must be regenerated | PR.DS-02, PR.AA-01, PR.PS-02 |

## Reviewed mappings

| Profile | Subcategories | Plugins | Rationale |
| --- | --- | --- | --- |
| Possible compromise | DE.AE-02, DE.CM-09, PR.PS-05, PR.IR-01 | 51988 | An unauthenticated root shell is listening; investigate as a possible compromise, remove the unauthorized service and block the port |
| Unsupported platform | PR.PS-02 | 201352 | Ubuntu 8.04 no longer receives security updates |
| Weak key material | PR.DS-02, PR.AA-01, PR.PS-02 | 32314, 32321 | Keys from the flawed Debian OpenSSL package are guessable; update and regenerate keys |
| Weak credential | PR.AA-01, PR.AA-03, PR.IR-01 | 61708 | VNC accepts the password `password`; set a strong credential and restrict access |
| Excessive share access | PR.AA-05, PR.DS-01 | 42256 | NFS exports are readable by any host |
| Vulnerable software | PR.PS-02 | 90509, 136769, 136808, 139915, 52611 | Known flaws in Samba, ISC BIND and the SMTP service; apply vendor updates |
| Vulnerable software, exposed | PR.PS-02, PR.IR-01 | 134862 (7 Nov scan only) | Tomcat AJP (Ghostcat) is reachable; update and restrict the AJP port |
| Weak crypto protocol | PR.DS-02, PR.PS-01 | 20007, 42873, 31705, 89058, 65821, 26928, 81606, 104743, 90317, 70658, 153953, 71049, 83738, 78479 | SSLv2/v3, TLS 1.0, weak/anonymous/export/RC4 ciphers and weak SSH algorithms on SMTP, PostgreSQL and SSH |
| Untrusted certificate | PR.DS-02, PR.AA-03 | 51192, 15901, 45411, 57582 | Self-signed, expired or wrong-hostname certificates on SMTP and PostgreSQL |
| Message integrity | PR.DS-02, PR.PS-01 | 57608 | SMB signing not required |
| Insecure configuration | PR.PS-01 | 11213 | HTTP TRACE/TRACK enabled |
| Information disclosure | PR.PS-01, PR.IR-01 | 10114 | ICMP timestamp replies reveal the host clock |
| Exposed service | PR.IR-01, PR.PS-01 | 10407 | X11 server reachable on 6000/tcp |

## Subcategories used

| Code | Outcome (CSF 2.0) |
| --- | --- |
| ID.AM-02 | Inventories of software, services, and systems managed by the organization are maintained |
| ID.RA-01 | Vulnerabilities in assets are identified, validated, and recorded |
| PR.AA-01 | Identities and credentials for authorized users, services, and hardware are managed by the organization |
| PR.AA-03 | Users, services, and hardware are authenticated |
| PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed |
| PR.DS-01 | The confidentiality, integrity, and availability of data-at-rest are protected |
| PR.DS-02 | The confidentiality, integrity, and availability of data-in-transit are protected |
| PR.PS-01 | Configuration management practices are established and applied |
| PR.PS-02 | Software is maintained, replaced, and removed commensurate with risk |
| PR.PS-05 | Installation and execution of unauthorized software are prevented |
| PR.IR-01 | Networks and environments are protected from unauthorized logical access and usage |
| DE.CM-09 | Computing hardware and software, runtime environments, and their data are monitored to find potentially adverse events |
| DE.AE-02 | Potentially adverse events are analyzed to better understand associated activities |

Check the outcome wording against the official CSF 2.0 document before quoting it in the submission.

## Still to do

- Have a team member check the reviewed mappings independently before submission.
- For new scans, add plugin-specific entries for any Low-or-higher finding that shows the "Keyword rule" basis.

## ISO/IEC 27002 and SETA (added)

Alongside NIST CSF 2.0, each finding is also mapped to the relevant **ISO/IEC 27002:2022** control(s) (for example 8.24 Use of cryptography, 8.8 Management of technical vulnerabilities, 8.3 Information access restriction), and human-factor findings carry a **SETA** (Security Education, Training and Awareness) recommendation mapped to ISO/IEC 27002 6.3 and NIST CSF PR.AT-01. The mapping lives in `risk_analysis.py` (`ISO_FOR_PROFILE`, `SETA_NOTES`) and is shown in the dashboard, the downloadable report and the CSV export. These pair the technical fixes with the standards and governance side of Information Assurance.

Reference: ISO/IEC 27001:2022 (ISMS requirements) and ISO/IEC 27002:2022 (information security controls).
