# Cyberlab Content-Quality Audit

> **2026-07-25.** Deep per-module read of all **61 modules** (37 Linux + 24 Windows) at commit
> `a5f2c0d`, graded on five dimensions: **training quality, command correctness, bloat,
> redundancy, tool-coverage completeness**. Method: 11 domain-batched expert readers audited the
> full README + `exercise/` of every module with an adversarial command-verification mandate,
> plus repo-wide static analysis (enrichment-tail sizing, prose de-duplication, artifact
> sha256-collision mapping, leaked-scaffolding grep). This audit measures *pedagogical quality*,
> not contract compliance (which is already 61/61 green).

---

## Verdict

**The core teaching is solid; the machine-generated "enrichment" wrapped around it is not, and the
exercise artifacts are largely fake.** Two independent failures compound:

1. **The enrichment tail is a liability.** Every module has an LLM-generated block appended under
   *"## MITRE ATT&CK & DFIR phase"* (headings: Essential Commands & Features, Threat Hunting,
   Detection Signatures, Adversary Emulation, Common Pitfalls, Real-World Case Study). This tail is
   **40% of all content in the lab (9,645 of 23,998 lines)** and is where nearly every defect lives:
   fabricated CLI flags, mislabeled ATT&CK IDs, duplicated blocks, and — in 9 modules — raw LLM
   planning scratchpad shipped verbatim into a public repo.

2. **The exercise artifacts don't match the lessons.** The `exercise/` folders ship a *handful of
   shared benign stand-ins reused under different filenames*, while each README's walkthrough and
   answer key were written for a unique fictional artifact. The result: **most answer keys cannot be
   reproduced against the files that actually ship.**

Both problems trace to the same root cause: content was **LLM-generated and appended without being
executed or verified against the shipped artifact.** The hand-written cores (Overview → Guided
walkthrough → Hands-on → Answer key) are frequently good (training-quality mostly 3–4/5); the
damage is concentrated in auto-generated material and un-grounded answer keys.

---

## The six systemic defects (ranked by severity)

### 1. Fabricated commands & flags — ~44 of 61 modules
The enrichment invents CLI syntax that does not exist, often **contradicting the module's own
correct usage a few lines away.** Confirmed examples (verbatim):

| Module | Fabrication | Reality |
|---|---|---|
| 21-yara | `yara -m mymodule.so file.exe`, `yara --extern var=value` | no `--module`/`--extern`; `-m` prints meta; externals are `-d`/`--define` (which the same module uses correctly) |
| 42-floss | `floss --max-length 100`, `capa --format json`, `capa --equivalences`, `42-floss-strings --filter …` (module name as a binary) | none exist |
| 34-clamav | `clamscan --yaravars="…"` | fabricated flag |
| 32-remnux | invents a REMnux tool named `d` with `-s/-x/-e` | no such tool |
| 24-wireshark | `tshark -e tls.handshake.ja3_hash` | JA3 is not a stock Wireshark field |
| 38 / 55 | `inetsim --smtp-port …`, `fakenet-ng --smb-listener`, `fakenet --dns-server`, FakeNet **YAML** config | INetSim/FakeNet configure via `.conf`/`.ini`, not these flags |
| 43-pe-bear | `pe-bear --file … --tls-callbacks/--overlay/--rich-header` (5 invented flags) | PE-bear is **GUI-only, no CLI** (sibling 56 even says so) |
| 46-cutter | Cutter described as a "binary rewriter" that "rewrites amsi.dll in memory"; `esz` emulation cmd; `F5` decompile | Cutter is a static viewer; commands are IDA's, not Cutter's |
| 13/28 | `SetBreakpoint`, `PatchMemory`, `SetBPX`, `dumpmem`, `.wr` | not x64dbg/WinDbg syntax |
| 44-windbg | `!dml_proc`, `!reg`; `0x1010`="VM_OP\|VM_WRITE" | commands don't exist; the mask math is wrong (should be 0x0028) |
| 17/31/54 | scdbg `-fhex`, `-i`, `-d addr size`, `-a`, `-r`, `-fopen`, `-snap`, `-dll` | scdbg uses `/f /foff /s`; 54 fabricates the exact flags its own table says don't exist |
| 45-ilspy | `ilspycmd --export-resources/-t/--public-only`, `de4dot --list-obfuscators/--don` | not real flags |
| 61-emulation | Qiling hook: wrong callback signature, JSON profile passed where a rootfs dir is expected, pointer never dereferenced | script does not run |
| 39-frida | `const { ObjC } = NativePointer;` | `ObjC` is a global, not a NativePointer property — throws |
| 03/23 | `psort.py --sourcetype/--parser`, `log2timeline.py --date-filter/--storage-file-size/--parsers list`, `-o jsonl` | wrong flags; listing is `--info`; output module is `json_line` |
| 02/20 | vol3 `--object-type`, `--verbose`, `timeliner --output-file`; **vol2 tooling** (`imageinfo`, `kdbgscan`, `psxview`, `hollowfind`) inside a vol3 module | none exist in vol3; contradicts the module's own "no profiles, auto-detect" teaching |
| 01/22/33/05/52 | `blkcalc -d img -u`, `sigfind -t jpeg`, `binwalk -R`=YARA, `scalpel -i`, `bp hw4 @ esp` | malformed / wrong-tool flags |

**Plus pervasive ATT&CK mislabeling** in the tails — wrong technique *names* for real IDs (e.g.
T1587, T1071.002, T1040, T1055.015, T1552.002, T1609, T1207, T1098.002, T1590, T1608, T1620↔T1621).

### 2. Broken artifact grounding — answer keys don't match shipped files (near-universal)
The `exercise/` artifacts are shared benign stand-ins; the READMEs describe bespoke samples. The
sha256-collision map proves it:

- **17 Windows PEs are byte-identical** — one 14,848-byte `sample.exe` reused as `hello.exe`,
  `benign_dropper.exe`, `hello_debug.exe`, and even 28's `unpacked_ref.exe` / `packed_hello_dump.exe`
  / `hello_plain.exe` (so the "packed→unpacked→dumped" story is three copies of one file).
- **8 forensic images are the same 8 MB blob** — a "memory image" (`02`), a "BitLocker volume"
  (`06`), a "FAT disk" (`01/05/22`), and a "raw disk" (`03`) are identical bytes. They are **not real
  filesystems/dumps** (`file` = `data`), so `vol`, `fls`, `mmls` fail and every disk/memory answer
  key is unreproducible.
- **5 shellcode `.bin` identical** (one inert NOP-sled+int3 marker blob) → every
  "scdbg → LoadLibraryA→GetProcAddress→WinExec(calc.exe)" trace is impossible.
- **10 `.c` sources identical** (frida's `target.c` is the same `puts()` stub — no strlen/getenv
  loop the lesson instruments); 4 PDFs, 4 pcaps, 4 .NET exes each identical across their modules.
- Doc modules (10/36/48/18) ship **RTF files posing as OLE `.doc`/`.xls`** and **plain-text PDFs
  with no `/JavaScript`** → `olevba`/`oledump`/`pdfid` produce nothing the key claims.
- **Missing artifacts:** 60-ad-attack-paths references a `lab_data.zip` SharpHound dataset that is
  **not shipped at all** (BloodHound, its headline tool, is never runnable); many `*.json`/`decompiled`/
  `floss.json` files are literal "BENIGN PLACEHOLDER" text stubs, not tool output.
- **Cross-module contradictions:** 01 & 22 ship the *same* sha256 but describe incompatible
  partition layouts (offset 0 vs 2048); 33 teaches `firmware.bin` but ships `firmware.dd`.

### 3. Bloat — 40% of the lab is generated tail
Enrichment tail as a share of module length: `11-offensive-kali` **60%**, `39-frida` 53%,
`19-script-malware` 53%, `36-oletools` 52% … median ≈ 45%. `61-emulation-analysis` is 815 lines —
its SOC and Attacker sections repeat a near-identical IOC/Detection/Source block ~10 times. Module
`57-forensic-acquisition` (which has **no** tail, 114 lines) is the cleanest in the lab — proof the
tail is droppable without loss.

### 4. Redundancy — within modules and across the curriculum
- **Within a module:** "Essential Commands & Features" pasted **2–3× verbatim** in 01, 05, 24, 26,
  36, 41, 43, 46, 19, 27, 29, 56 (and others).
- **Copy-pasted regardless of topic:** the YARA rule `EXPL_Office_TemplateInjection_Aug19` appears
  in **8 modules** (including dynamic-debugging and memory-forensics, where template injection is
  irrelevant); `ScanBox_Malware_Generic` in 7; identical Sandworm/RedCanary "Real-World Case Study"
  and Zeek/Suricata/Sysmon SOC paragraphs across whole batches.
- **Overlapping modules that teach the same thing:**
  - **.NET (14/29/45/53):** four modules, **one shared assembly**, same de4dot→decompile spine →
    collapse to ~3 (merge 14+29; keep 45 for ILSpy-CLI depth, 53 for capa/case).
  - **Shellcode (17/31/54):** 31 is a strict subset of 17 (same blob, drops sclauncher) → merge
    17+31; 54 is distinct.
  - **07/24/50** teach the same pcap extraction thrice (same 408-byte capture).
  - **10 = 36 + 37** (maldocs is a superset of oletools + pdf); **01 ≈ 22** (sleuthkit);
    **12/30/43/56** recycle one PE-static narrative; **35/46** are the same Rizin engine.

### 5. Capstones aren't capstones (track T7)
Only **51-linux-triage-workflow** is designed as a genuine integrated multi-tool investigation
(and 55 as a real detonation narrative). **47/48/49 are base modules re-skinned with "Scenario:"
framing** — 47 = 20-volatility, 48 = 36-oletools, 49 = 03/04 timeline+registry — adding no new
investigative pivot. Decisively, **all five are uncompletable end-to-end** because the shipped
artifact doesn't match the walkthrough (memory.raw/triage_sample.raw are string blobs, not images;
`beacon_test.hta` is a text stub; bodyfiles list different paths/timestamps than the answer key).

### 6. Integrity leaks into a public repo
- **9 modules leaked raw LLM planning scratchpad into shipped READMEs** (02, 07, 08, 10, 23, 40,
  45, 53, 55) — e.g. *"We need to output only the subsection markdown… Word count 180-240…",
  "Actually, we need a technique not in the excluded list, so we will not state T1572…"*. In 23 the
  scratchpad **replaced the entire Guided walkthrough** — the module has no working walkthrough.
- **A refusal-test canary string** (`ANTHROPIC_MAGIC_STRING_TRIGGER_REFUSAL_`) is embedded in a
  YARA rule in `42-floss-strings`.
- **All 61 modules carry raw `<!-- cyberlab-enriched -->` markers**; 60 carry trailing bare-URL
  dump blocks (v2–v6) with broken markdown; multiple sections truncate mid-sentence/mid-URL.

---

## Bright spots (the model to copy)
- **58-eventlog-hunting** — honest, correct commands (hayabusa/chainsaw/EvtxECmd/Sigma all valid),
  genuine depth, real DE-validation section. The best module in the lab.
- **57-forensic-acquisition** — cleanest commands (ewf-tools/dc3dd all correct), **no enrichment
  tail**. Proves lean is better.
- **44-windbg-deep**, **27-ghidra-scripting**, **15-behavioral-dynamic**, **39-frida (core)**,
  **51-linux-triage (design)** — strong, well-grounded cores; only the appended tail drags them down.

---

## Per-dimension summary (61 modules)

| Dimension | State |
|---|---|
| **Training quality** (core) | Generally good — mostly 3–4/5. Well-written prose, logical progression. |
| **Command correctness** | **Poor** — ~44/61 contain fabricated flags/commands; pervasive ATT&CK mislabels. Almost all errors are in the generated tail. |
| **Bloat** | **Poor** — 40% of all content is generated tail; median ~45% per module. |
| **Redundancy** | **Poor** — 2–3× repeated blocks within modules; ~10 modules are merge candidates; boilerplate pasted lab-wide. |
| **Tool coverage** | **Mixed** — CLI tools usually demonstrated in the core; GUI tools (PE-bear, Cutter, dnSpy, x64dbg) hand-waved or given fake CLIs; headline tools sometimes not runnable (BloodHound, Volatility, Hindsight) because the artifact is a stub. |

---

## Remediation plan (prioritized)

**P0 — Integrity (do first; public repo).**
1. Delete the 9 leaked LLM-scratchpad blocks (02/07/08/10/23/40/45/53/55) and **rewrite 23's
   missing Guided walkthrough**. Remove the `ANTHROPIC_MAGIC_STRING_TRIGGER_REFUSAL_` rule in 42.
2. Strip raw `<!-- cyberlab-enriched -->` markers and the v2–v6 bare-URL dump tails from all 61.
   Fix mid-sentence truncations.

**P1 — Stop shipping fabrications.**
3. **Delete the entire generated enrichment tail** (everything after the clean ATT&CK bullet list
   under "## MITRE ATT&CK & DFIR phase") lab-wide. This removes ~9,600 lines, ~44 modules' worth of
   fabricated commands, all duplicated blocks, and the mislabeled-ATT&CK problem in one pass — with
   near-zero pedagogical loss (57 already proves the core stands alone). Re-add depth only where a
   human verifies it (see P3).
4. If any enrichment is kept, **every command must be run against `--help`/the tool before it
   ships.** No LLM-authored command survives unexecuted.

**P2 — Fix the artifacts (the answer-key problem).**
5. Make `sample_generators.py` emit **per-module-unique, real artifacts** that actually carry what
   the answer key asserts: real FAT/NTFS images (not string blobs) for disk/memory modules, an
   obfuscated `dropper.js` with a real decode loop, OLE2 docs (not RTF) with a real `AutoOpen`,
   PDFs with real `/OpenAction`+`/JS`, distinct packed≠unpacked≠dumped PEs, the missing
   `lab_data.zip` for 60. Then **regenerate every answer key from the actual artifact bytes** (or
   assert-test it, as the VM test harness already does for a subset).
6. Reconcile cross-module hash contradictions (01/22; 33/57).

**P3 — Consolidate & deepen.**
7. Merge the redundant sets: .NET 14+29 → one foundation; shellcode 17+31 → one; fold 47/48/49
   into their base modules or rewrite them as *real* multi-tool investigations like 51. Net ~6–8
   fewer modules, each stronger.
8. Give GUI tools (PE-bear/Cutter/dnSpy/x64dbg) real click-path workflows (as 46 and 30 already
   do well) instead of invented CLIs.
9. Replace generic "capstone" framing with genuine integrated investigations that chain ≥3 tools
   with pivots and a conclusion (51 is the template).

**Guardrail:** the root cause is *generate-and-append without execution*. Any future enrichment
loop must **execute every command and validate every answer key against the shipped artifact
before commit** — the existing `tests/test_labs.sh` harness is the right gate; extend it to fail on
un-grounded answer keys and unverified commands, and disable prose enrichment until it does.
