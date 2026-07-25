# 23 * Plaso super-timeline deep-dive -- LAB-LINUX

## Overview (plain language)
When you investigate a hacked or infected computer, one of the hardest questions is "what happened, and in what order?" Every file, log, browser visit, and registry change leaves a tiny timestamp behind, scattered across dozens of different places. Plaso (with its command-line front-end log2timeline) is a tool that automatically reads all of those scattered time records from a disk image and merges them into one giant, sortable list called a "super-timeline." mactime is an older, simpler companion that turns filesystem time data into a readable day-by-day report. Together they let an analyst press play on a machine's history and watch events unfold minute by minute instead of guessing.

## Tools covered
| Tool | Install | Purpose |
|---|---|---|
| Plaso | apt install plaso | Framework that parses many artifact types into a single timeline storage file (.plaso) and exports it ([plaso.readthedocs.io](https://plaso.readthedocs.io/en/latest/)) |
| log2timeline | apt install plaso | The `log2timeline.py` collection engine that walks an image/mount/directory and extracts timestamped events into a `.plaso` file ([plaso.readthedocs.io — Using log2timeline](https://plaso.readthedocs.io/en/latest/sources/user/Using-log2timeline.html)) |
| mactime | apt install sleuthkit | Converts a Sleuth Kit `fls`/`ils` body file into an ASCII, chronological MAC(b) timeline ([sleuthkit.org — mactime](https://www.sleuthkit.org/sleuthkit/man/mactime.html)) |

Note: Plaso also ships `psort.py` (sort/filter/export) and `pinfo.py` (inspect a `.plaso` file); both are part of the `plaso` package ([plaso.readthedocs.io — Using psort](https://plaso.readthedocs.io/en/latest/sources/user/Using-psort.html)).

## Learning objectives
- Generate a `.plaso` storage file from a mounted artifact set using `log2timeline.py`.
- Convert a `.plaso` file into a filterable CSV super-timeline with `psort.py`.
- Produce a filesystem timeline from a Sleuth Kit bodyfile using `mactime`.
- Filter a super-timeline to a specific date window and identify the earliest suspicious event.

## Environment check
```bash
# Confirm the Plaso tools and Sleuth Kit are installed on LAB-LINUX (SIFT)
log2timeline.py --version
psort.py --version
mactime -V
```
Expected output: `log2timeline.py` and `psort.py` each print a `plaso - ... version YYYYMMDD` banner (Plaso releases are date-versioned, e.g. `20230717`, per the [Plaso releases page](https://github.com/log2timeline/plaso/releases)), and `mactime -V` prints the Sleuth Kit version string (e.g. `The Sleuth Kit ver 4.12.1` — current releases are listed on the [Sleuth Kit GitHub releases](https://github.com/sleuthkit/sleuthkit/releases)). If any command is "not found", install with `sudo apt install plaso sleuthkit` ([kali.org/tools/plaso](https://www.kali.org/tools/plaso/), [kali.org/tools/sleuthkit](https://www.kali.org/tools/sleuthkit/)).

## Guided walkthrough

This module builds a forensic **timeline** from a Sleuth Kit *body file* and reads it with `mactime`. In a full investigation you would first run `log2timeline.py` across a mounted disk image to produce a Plaso *super-timeline*; here the `exercise/` directory ships a ready-made body file (`bodyfile.txt`) so the timeline mechanics can be practised without standing up a disk image. A body file is the pipe-delimited output of `fls -m` / `ils -m`; its columns are `MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime` (see [sleuthkit.org — body file format](https://wiki.sleuthkit.org/index.php?title=Body_file)).

**1. Inspect the raw body file.** Confirm what you were handed before processing it:
```bash
cat exercise/bodyfile.txt
```
Each row is one filesystem object; the final four columns are its `atime`, `mtime`, `ctime` and `crtime` as Unix epoch seconds. The three benign entries here are `/etc/passwd`, `/home/analyst/notes.txt`, and `/tmp/benign_stage.bin`.

**2. Render the timeline with mactime.** `mactime` sorts the events chronologically and prints a readable timeline. `-d` makes the output comma-delimited (CSV); `-b` names the body file:
```bash
mactime -d -b exercise/bodyfile.txt > timeline.csv
head timeline.csv
```
Each output row carries a **MACB** flag field: `m` = modified, `a` = accessed, `c` = metadata changed, `b` = *born* (created / `crtime`). One filesystem event can set several of these at once, so a file may appear on more than one row.

**3. Isolate creation events.** To answer "when was each file first created", keep only rows whose MACB field contains `b`:
```bash
mactime -d -b exercise/bodyfile.txt | awk -F',' '$3 ~ /b/' | sort
```
The earliest `...b` row is the first object created on the volume — the anchor an examiner uses to bound when activity began. In a real case you then correlate that instant against network logs, process-execution artifacts, and persistence write-times. An `$STANDARD_INFORMATION` creation time that predates the matching `$FILE_NAME` time is the classic tell of [T1070.006 – Indicator Removal: Timestomp](https://attack.mitre.org/techniques/T1070/006/).

## Hands-on exercise
Using the sample in this module's `exercise/` directory, build a super-timeline and answer: **What is the date/time of the earliest file-creation ("...b" MACB) event in the timeline, and which file path does it belong to?**

Sample declaration:
- **Type:** Sleuth Kit bodyfile (plain-text pipe-delimited `MD5|name|inode|...|mtime|atime|ctime|crtime` records) named `bodyfile.txt`, plus a small directory `artifacts/` of inert benign log/text files. (Body file column layout per [sleuthkit.org — body file format](https://wiki.sleuthkit.org/index.php?title=Body_file).)
- **Safe origin:** Generated on the SIFT VM from a throwaway ext4 loopback image populated with empty benign files (`touch`/`fls`). Contains **no live malware**, no executable payloads, and requires **no network egress** to process.
- **sha256 (bodyfile.txt):** `ad0a859947384b0ad9e942aaa37633ba181b3f2c701d0d3e72ef3265a48fba8d`

## SOC analyst perspective

In IR the super-timeline is the backbone of the examination phase: after Security Onion alerts on suspicious activity (a Suricata IDS hit, a Zeek log anomaly, or a Sigma-based detection surfaced in the Alerts interface), you pull the endpoint's disk image and run `log2timeline.py` to reconstruct exactly when the intrusion began and how it progressed ([securityonion.net docs](https://docs.securityonion.net/en/2.4/)). The super-timeline’s value lies in its ability to correlate disparate artifacts on a single chronological axis. While Kibana provides high-level pivoting, the raw Plaso CSV enables programmatic filtering and micro-level reconstruction.

Concrete pivots:

- **Time-anchor the network to the disk.** Take the connection time from a Zeek `conn.log` / Suricata alert in Security Onion and filter the Plaso CSV to a tight window around it (`psort.py ... "date > '...' AND date < '...'"`) to find the file drop or process-execution artifact that immediately preceded the callback. Zeek and Suricata logs are viewable/pivotable in Kibana/Elastic within Security Onion ([Security Onion — Zeek](https://docs.securityonion.net/en/2.4/zeek.html), [Suricata](https://docs.securityonion.net/en/2.4/suricata.html)). The mechanism relies on network callbacks typically occurring seconds after payload execution. By narrowing the timeline to a ±30-second window, the analyst identifies the exact PE file dropped and the process that launched it. Plaso’s `pe` parser extracts compile timestamps, enabling detection of packed binaries.
- **Detect timestomping (T1070.006).** In the timeline, compare NTFS `$STANDARD_INFORMATION` vs `$FILE_NAME` times for the same file; a `$SI` time older than the `$FN` time, or sub-second-zeroed `$SI` timestamps, is a classic timestomp tell. Plaso's `filestat`/NTFS parsers surface both attribute sets ([plaso.readthedocs.io](https://plaso.readthedocs.io/en/latest/)); the discrepancy is the documented detection for T1070.006 ([attack.mitre.org/techniques/T1070/006](https://attack.mitre.org/techniques/T1070/006/)). Timestomping tools modify only the `$SI` timestamps, leaving `$FN` intact. Plaso’s NTFS parser extracts both, so sorting by `$FN` creation time reveals inconsistencies with `$SI` modification time.
- **Detect log clearing (T1070.001).** A gap in the Windows Security log paired with Event ID 1102 ("audit log was cleared") is the primary signal; Security Onion ingests Windows event logs so this can be alerted/hunted in Elastic ([attack.mitre.org/techniques/T1070/001](https://attack.mitre.org/techniques/T1070/001/)). Plaso’s `winevtx` parser preserves sequence numbers, enabling detection of missing records between consecutive events. This gap analysis confirms defense evasion activity.
- **Persistence timing.** For T1053.005 (Scheduled Task) and T1547.001 (Registry Run Keys / Startup Folder), the timeline exposes when the Task XML, `at`/`cron` entry, or `Run` key value was actually written versus its claimed metadata ([T1053.005](https://attack.mitre.org/techniques/T1053/005/), [T1547.001](https://attack.mitre.org/techniques/T1547/001/)). Scheduled task persistence creates an XML file in `C:\Windows\System32\Tasks\`. The timeline shows file creation time alongside the task’s registered trigger time from Event ID 106; a future trigger time combined with immediate file creation indicates a delayed execution to evade immediate detection.
- **Detect lateral movement (T1570).** A timeline can reveal the creation of a service (e.g., `sc.exe create`) or a remote scheduled task (`schtasks /create /s TARGET`) on a remote host. Look for `Service Control Manager` Event ID 7045 (service installed) or `TaskScheduler` Event ID 106 (task registered) in the Windows System log, which Plaso parses. The timeline can correlate these with network connections from the source host, visible in Zeek `conn.log` fields `id.orig_h`, `id.resp_h`, and `proto` ([T1570](https://attack.mitre.org/techniques/T1570/)). Correlating the service creation timestamp with Zeek `conn.log` entries confirms the lateral movement vector (SMB, RDP, WMI).
- **Detect file exfiltration (T1041).** A timeline can show large file writes to staging directories (e.g., `C:\Windows\Temp\`, `%TEMP%`) followed by network connections to external IPs. Filter the Plaso CSV for `source` containing `WEBHIST` (browser downloads) or `LNK` (shortcut files) and `desc` containing `URL` or `Target` pointing to remote shares or cloud storage. Correlate with Zeek `files.log` `tx_hosts` and `conn.log` `resp_bytes` spikes ([T1041](https://attack.mitre.org/techniques/T1041/)). Plaso’s `filestat` parser records file sizes, so filtering for files above a threshold near the exfiltration time identifies staged data.
- **Detect PowerShell execution (T1059.001).** The super-timeline exposes PowerShell via ScriptBlock Logging (Event ID 4104) and Process Creation (Event ID 4688) when `powershell.exe` or `pwsh.exe` is invoked. Filtering for these event IDs reveals deobfuscated commands and `.ps1` script file creation times. A `.ps1` file written to `%TEMP%` seconds before a process creation event is a common indicator. PowerShell is heavily used for living-off-the-land because it provides deep system access with minimal footprint, making timeline analysis essential for detection. This technique is documented in FireEye’s research on fileless malware ([FireEye — Fileless Malware](https://www.fireeye.com/blog/threat-research/2017/06/fileless-malware.html)).

This workflow follows the SANS super-timeline analysis method ([SANS DFIR blog](https://www.sans.org/blog/).

## Attacker perspective
Attackers know timelines betray them, so they actively fight timestamp evidence. Concrete TTPs and their residue:

- **Timestomping (T1070.006).** Tooling (e.g. the Metasploit `timestomp` module, or PowerShell setting `[IO.File]::SetCreationTime`) rewrites the NTFS `$STANDARD_INFORMATION` M/A/C/B times so a malicious binary blends into an old system-file cluster. Weakness: the `$FILE_NAME` attribute is not writable by these user-mode techniques and is captured separately by Plaso, so the forged `$SI` MACB rarely matches `$FN`, and it almost never matches independent sources (Prefetch, `Amcache.hve`, Windows event logs, `$UsnJrnl`, browser history) that Plaso also harvests ([T1070.006](https://attack.mitre.org/techniques/T1070/006/), [plaso.readthedocs.io](https://plaso.readthedocs.io/en/latest/)).
- **Log clearing / file deletion (T1070.001, T1070.004).** Clearing the Windows event log (leaving Event ID 1102) or deleting a dropper does not erase the NTFS change journal (`$UsnJrnl:$J`), `$LogFile`, `$MFT` resident/unallocated entries, Registry shellbags, or Prefetch — all of which log2timeline parses, so deleted activity is frequently reconstructed ([T1070.001](https://attack.mitre.org/techniques/T1070/001/), [T1070.004](https://attack.mitre.org/techniques/T1070/004/)).
- **Persistence footprints.** A scheduled task writes an XML under `C:\Windows\System32\Tasks\` and registers keys under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache` (T1053.005); a Run-key implant writes to `HKCU\...\CurrentVersion\Run` (T1547.001). Both create hive write-times the timeline records even when the payload's own timestamps are forged ([T1053.005](https://attack.mitre.org/techniques/T1053/005/), [T1547.001](https://attack.mitre.org/techniques/T1547/001/)).
- **Evasion limits.** The only robust evasion is anti-forensics against ALL sources simultaneously (kernel-level time hooks, wiping the change journal, disabling Prefetch/logging beforehand) — expensive, noisy, and itself an anomaly. The super-timeline's strength is cross-source correlation: it surfaces the inconsistency the intruder could not scrub everywhere at once.
- **Lateral movement artifacts (T1570).** Attackers using `sc.exe` or `schtasks` to move laterally leave behind service creation events (Event ID 7045) and scheduled task registration events (Event ID 106) in the Windows System log. Even if logs are cleared, the NTFS `$UsnJrnl` may retain the file creation of the service binary or task XML. Plaso's `winevtx` parser extracts these events, and the timeline can show the exact second the remote execution was attempted ([T1570](https://attack.mitre.org/techniques/T1570/)).
- **Exfiltration staging (T1041).** Attackers often stage data in temporary directories before exfiltration. The timeline will show large file writes (e.g., `C:\Windows\Temp\large.zip`) with timestamps that can be correlated with outbound network connections in Zeek `conn.log`. Browser history (parsed by Plaso's `chrome_history`, `firefox_history` plugins) may also show uploads to cloud storage or paste sites ([T1041](https://attack.mitre.org/techniques/T1041/)).

## Answer key
Expected finding: the earliest creation (`...b`) event is **`Tue Nov 14 2023 22:13:20 UTC`** for the path **`/etc/passwd`** (Unix epoch `1700000000`, the smallest `crtime` in the body file; `/home/analyst/notes.txt` was born at `1700000200` = 22:16:40 and `/tmp/benign_stage.bin` at `1700000300` = 22:18:20).

Commands that produce it:
```bash
# Comma-delimited timeline, keep only creation-flagged rows, take the earliest
mactime -d -b exercise/bodyfile.txt | awk -F',' '$3 ~ /b/' | sort | head -n 1
# -> Tue Nov 14 2023 22:13:20,...,...b..,/etc/passwd

# Cross-check the raw epoch directly (crtime is the last pipe-delimited column)
awk -F'|' '{print $11, $2}' exercise/bodyfile.txt | sort -n | head -n 1
# -> 1700000000 /etc/passwd   ( date -u -d @1700000000  =>  Tue Nov 14 22:13:20 UTC 2023 )
```

> Note: this module ships a body file, so the `mactime` slice above is fully reproducible offline. To practise the full Plaso super-timeline (`log2timeline.py` -> `psort.py`), run `log2timeline.py` against a disk image on the SIFT VM; the `exercise/artifacts/` stub here is a placeholder, not a Plaso storage file.

Sample sha256 (`bodyfile.txt`): `ad0a859947384b0ad9e942aaa37633ba181b3f2c701d0d3e72ef3265a48fba8d`

## MITRE ATT&CK & DFIR phase
- **T1070.006** — Indicator Removal: Timestomp (detected via `$FILE_NAME` vs `$STANDARD_INFORMATION` discrepancies in the timeline) — https://attack.mitre.org/techniques/T1070/006/
- **T1070.001** — Indicator Removal: Clear Windows Event Logs (residual journal/USN entries and Event ID 1102 recovered) — https://attack.mitre.org/techniques/T1070/001/
- **T1070.004** — Indicator Removal: File Deletion (deleted droppers reconstructed from `$UsnJrnl`/`$MFT`) — https://attack.mitre.org/techniques/T1070/004/
- **T1053.005** — Scheduled Task/Job: Scheduled Task; **T1547.001** — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder (persistence write times) — https://attack.mitre.org/techniques/T1053/005/ , https://attack.mitre.org/techniques/T1547/001/
- **T1570** — Lateral Tool Transfer (detected via service/task creation events and network correlation) — https://attack.mitre.org/techniques/T1570/
- **T1041** — Exfiltration Over C2 Channel (detected via staging file writes and network connections) — https://attack.mitre.org/techniques/T1041/
- **DFIR phase:** Examination & Analysis (timeline reconstruction), supporting Identification of the earliest compromise indicator.


## Sources
Claim → source mapping (all URLs are official tool docs / repos, MITRE ATT&CK, SANS, or recognized project docs):

- Plaso is a framework that parses many artifacts into a `.plaso` storage file and exports it — Plaso official docs: https://plaso.readthedocs.io/en/latest/
- `log2timeline.py` collection engine, `--storage-file`, positional source, `--status_view` behavior, source auto-detection — Plaso "Using log2timeline": https://plaso.readthedocs.io/en/latest/sources/user/Using-log2timeline.html
- `psort.py` sort/export, `-o l2tcsv`, `-w`, event-filter syntax, l2tcsv header fields, de-duplication — Plaso "Using psort": https://plaso.readthedocs.io/en/latest/sources/user/Using-psort.html and "Event filters": https://plaso.readthedocs.io/en/latest/sources/user/Event-filters.html
- Plaso date-based release/version scheme (banner format) — Plaso releases: https://github.com/log2timeline/plaso/releases
- `mactime` builds a MAC(b) timeline from a Sleuth Kit body file; `-b`, `-d` (comma-delimited) flags — Sleuth Kit `mactime` manual: https://www.sleuthkit.org/sleuthkit/man/mactime.html
- Sleuth Kit body file column layout (`MD5|name|inode|...|mtime|atime|ctime|crtime`) — Sleuth Kit wiki, Body file format: https://wiki.sleuthkit.org/index.php?title=Body_file
- Sleuth Kit version string / current releases — Sleuth Kit GitHub releases: https://github.com/sleuthkit/sleuthkit/releases
- Install packages on Kali/SIFT — Kali Tools Plaso: https://www.kali.org/tools/plaso/ ; Kali Tools Sleuth Kit: https://www.kali.org/tools/sleuthkit/
- Super-timeline analysis methodology — SANS DFIR "Digital Forensic SIFTing: Super Timeline Analysis and Creation": https://www.sans.org/blog/digital-forensic-sifting-super-timeline-analysis-and-creation/
- Security Onion ingestion/pivots (Zeek, Suricata, Elastic/Kibana) — Security Onion docs: https://docs.securityonion.net/en/2.4/ ; Zeek: https://docs.securityonion.net/en/2.4/zeek.html ; Suricata: https://docs.securityonion.net/en/2.4/suricata.html
- T1070.006 Timestomp (detection via `$SI` vs `$FN`) — MITRE ATT&CK: https://attack.mitre.org/techniques/T1070/006/
- T1070.001 Clear Windows Event Logs (Event ID 1102) — MITRE ATT&CK: https://attack.mitre.org/techniques/T1070/001/
- T1070.004 File Deletion — MITRE ATT&CK: https://attack.mitre.org/techniques/T1070/004/
- T1053.005 Scheduled Task (Tasks path / TaskCache) — MITRE ATT&CK: https://attack.mitre.org/techniques/T1053/005/
- T1547.001 Registry Run Keys / Startup Folder — MITRE ATT&CK: https://attack.mitre.org/techniques/T1547/001/
- T1570 Lateral Tool Transfer (detection via service/task creation events) — MITRE ATT&CK: https://attack.mitre.org/techniques/T1570/
- T1041 Exfiltration Over C2 Channel (detection via staging file writes and network connections) — MITRE ATT&CK: https://attack.mitre.org/techniques/T1041/
- Plaso parsers for Windows events (`winevtx`), browser history (`chrome_history`, `firefox_history`), and NTFS artifacts (`filestat`, `usnjrnl`) — Plaso parsers documentation: https://plaso.readthedocs.io/en/latest/sources/user/Event-filters.html#parsers
- Zeek log fields (`conn.log`, `files.log`) for network correlation — Zeek logs documentation: https://docs.zeek.org/en/current/script-reference/log-files.html
- https://www.sans.org/white-papers/
- https://www.sans.org/security-resources/posters/file-system
- https://attack.mitre.org/techniques/T1083/
- https://www.sans.org/white-papers/398/
- [SANS DFIR blog](https://www.sans.org/blog/)
- https://www.fireeye.com/blog/threat-research/2017/06/fileless-malware.html

## Related modules
- [Timeline / super-timelining](../03-timeline-analysis/README.md) -- shares log2timeline as the core timeline engine.
- [Scenario: intrusion timeline reconstruction](../49-intrusion-timeline-case/README.md) -- applies plaso end-to-end in a full intrusion case.
- [Volatility 3 deep-dive (memory plugins & workflow)](../20-volatility-deep/README.md) -- same learning path (Deep-dives); memory-side timeline correlation.
- [YARA rule authoring & threat hunting](../21-yara-authoring/README.md) -- same learning path (Deep-dives); pairs signatures with timeline findings.
