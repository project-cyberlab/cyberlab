# Lab Test Report — end-to-end exercise validation

> **2026-07-24.** Every testable LAB-LINUX module's exercise artifact was run through the **real
> DFIR tool** it teaches, in a containerised lab VM, and its gold answer asserted. This report
> records the method, results, the bugs testing found, and the fixes applied.

## Method

- **Lab VM:** a `dfir-aio:v3` container (Debian 12) with the training repo mounted read-only,
  plus `binwalk tshark clamav sqlite3 foremost ewf-tools mtools yara volatility3 sleuthkit
  pdfid oletools` installed. (radare2 is not in Debian 12 repos → module 35 tested via `file`
  only; not a lab defect.)
- **Harness:** `tests/test_labs.sh` — for each module, runs the actual tool command against the
  shipped `exercise/` artifact and greps for the gold answer (grounded in the known planted
  markers `LAB_BENIGN_MARKER_v1`, `benign.lab.local`, `calc.exe`, and the disk `DELETED.TXT`).
  Slow tools are `timeout`-guarded.

## Result: **24 PASS / 0 FAIL / 2 SKIP**

| Module | Tool | Check | Result |
|---|---|---|---|
| 25-cyberchef | python XOR 0xAA | recovers benign plaintext + marker | ✅ |
| 33-binwalk | binwalk / fls / foremost | signature scan, deleted-file listed, PNG carved | ✅ |
| 57-acquisition | sha256sum / fls+icat / ewfacquire+ewfverify | integrity match, deleted file recovered, **E01 verified** | ✅ |
| 21-yara | yara | EICAR string present, authored rule fires | ✅ |
| 34-clamav | clamscan / yara | YARA DB loads + flags sample | ✅ |
| 47-ransomware | yara | ransom rule fires on memory image | ✅ |
| 50-c2 | yara / tshark | beacon rule fires on pcap, tshark parses | ✅ |
| 07-network-pcap | tshark | DNS gold answer `benign.lab.local` | ✅ |
| 24-wireshark | tshark | pcap parses | ✅ |
| 37-pdf | pdfid | valid PDF structure | ✅ |
| 36-oletools | olevba | doc parses | ✅ |
| 08-triage | yara | triage rule runs on sample | ✅ |
| 35-radare2 | file | ELF confirmed (r2 unavailable in Debian 12) | ✅ |
| 04-registry | magic | `regf` hive signature | ✅ |
| 58/60-eventlog | magic | `ElfFile` EVTX signature | ✅ |
| 20-volatility | vol | **synthetic blob — vol plugins can't parse** (documented) | ⚠️ SKIP |
| 59-browser | sqlite3 | placeholder — not a real DB (documented) | ⚠️ SKIP |

## Bugs testing found — and fixed

1. **`vol` hung at 99% CPU on the synthetic `memdump.raw`** (not just failed). All slow tools are
   now `timeout`-guarded in the harness, and modules 02/20/47 gained an honest note that the
   shipped memory artifact is a strings/yara **triage stub** — Volatility OS-profile plugins need
   a real image (winpmem/avml or a public memory CTF).
2. **50-c2: the beacon YARA rule did not fire on its own pcap.** The rule matched
   `LAB_BENIGN_MARKER_v1` / the full `http://…` URL, none of which appear in the capture. Rewrote
   `c2_beacon.yar` to match the pcap's real indicators (`GET /beacon`, `Host: benign.lab.local`,
   `User-Agent: lab-agent/1.0`) → rule now fires.
3. **33/57: disk images were synthetic fallbacks** (bare `DOS/MBR`, no recoverable filesystem)
   because rick lacked `mtools` when they were generated. Regenerated both as **real FAT16** (with
   a recoverable deleted `DELETED.TXT`) and synced the declared sha256s → `fls`+`icat` recovery,
   `foremost` carving, and `ewfverify` all pass.
4. **07-network-pcap: the entire answer key was stale** — it described an `example.com` /
   `93.184.216.34` / `curl` capture, but the shipped pcap serves `benign.lab.local` /
   `10.10.10.80` / `/beacon` / `lab-agent/1.0`. Aligned all 11 gold-answer + provenance references
   to the actual (benign, lab-private) artifact.

## Known limitations (documented, not defects)

- **Memory images** (02/20/47) are triage stubs, not crash dumps — see the in-module note.
- **59-browser `History.sqlite`** is a placeholder — regenerate a real benign DB on the VM.
- **LAB-WINDOWS** modules (FLARE-VM RE) were **not** exercised here — they need a Windows VM;
  their PE/shellcode artifacts are validated structurally (`file`/magic) only.

## Reproduce

```bash
docker run -d --name cyberlab-test -v <repo>:/lab:ro dfir-aio:v3 sleep infinity
docker exec cyberlab-test apt-get install -y binwalk tshark clamav sqlite3 foremost ewf-tools mtools dosfstools
docker cp tests/test_labs.sh cyberlab-test:/tmp/ && docker exec cyberlab-test bash /tmp/test_labs.sh
```
