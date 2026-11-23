# Recover — re-scan and verify remediation

Added on 24 November 2026 (proposal methodology: "Recover and Verification — after remediation in the lab, selected systems can be re-scanned to verify whether the identified weakness has been addressed").

## The comparison feature

[compare.py](compare.py) and the `/compare` page compare two scans of the same host and classify every finding, matched by Nessus plugin id, as:

- **Resolved** — present in the earlier scan, gone in the later one.
- **New** — absent earlier, present later.
- **Unchanged** — present in both.

It shows resolved/new/unchanged counts (with a Low-or-higher breakdown) and lists the resolved and new findings with severity, plugin and port. Open it from the dashboard's **Compare scans** button, or pick the before/after scans from the dropdowns.

This is the platform's remediation-verification view: fix a finding, re-scan the host, and the comparison shows it move to **Resolved**.

## Worked example (current data)

Comparing **Metasploitable2-Basic-1** (7 November) as "before" with **Metasploitable2-Basic-2** (24 November) as "after":

- **2 resolved**: Apache Tomcat AJP "Ghostcat" (Critical, plugin 134862) and AJP Connector Detection (Info, plugin 21186), both on 8009/tcp.
- 0 new, 102 unchanged.

Note on cause: in this example the Tomcat AJP connector was simply not running at the second scan (see [NESSUS_IMPORT.md](NESSUS_IMPORT.md)), rather than being patched. The comparison view reports *what changed*; the analyst confirms *why*. A deliberate remediation — for example blocking the bind-shell port at pfSense, changing the weak VNC password, or disabling a service — would appear in exactly the same way: the finding moves to Resolved on the next scan.

## How to run a real remediation cycle

1. Record the baseline (an imported scan of the host).
2. Apply a fix in the lab (service config, patch, or a pfSense firewall rule).
3. Re-scan the host in Nessus and import the new HTML report (see [NESSUS_IMPORT.md](NESSUS_IMPORT.md)).
4. Open `/compare` and confirm the finding is now under **Resolved**, with nothing important under **New**.

A re-scan takes roughly 40 minutes for this target; keep the lab running until it finishes.
