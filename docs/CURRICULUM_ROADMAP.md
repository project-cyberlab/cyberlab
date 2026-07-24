# Cyber Tools Training Lab — Audit & Curriculum Roadmap

> **Status:** 2026-07 full-project audit + research-backed reorganization plan.
> This document is the reorganization source of truth. It records (1) what the audit found,
> (2) the phase-ordered learning-track overlay that reorganizes navigation without renumbering,
> (3) a per-module **Definition of Done**, and (4) a prioritized improvement roadmap for the
> autonomous enrichment loop to work forever. Research citations are inline.

---

## 1. Audit findings (2026-07)

**Scale & compliance — strong.** 61 modules across two VMs (LAB-LINUX = SIFT+REMnux+Kali;
LAB-WINDOWS = FLARE-VM). All 61 pass the 12-section contract validator; **0** modules have
missing sections, duplicate `###` titles, or zero sources. Median module ≈ 4,330 words
(~260k words total). Real-content coverage: 52/61 reference real SigmaHQ signatures,
47/61 carry a real YARA rule, 61/61 have a MITRE-grounded case study, 49/61 name a real
threat actor, 59/61 declare a real sample SHA-256. **119 benign exercise artifacts** are
committed across 54 modules — the labs are genuinely runnable, not just readable.

**Gaps found (ranked):**

| # | Finding | Detail | Severity |
|---|---|---|---|
| 1 | **4 thin modules** | 57 (1,367 w), 58 (1,702), 59 (1,942), 60 (2,002) are ~⅓ the depth of peers (median 4,330). Added in the tool-gap phase; never given the enrichment pass. Content is *real and correct* — just missing the depth layers (deep SOC/attacker prose, signatures section on 57). | High |
| 2 | **7 modules lack exercise artifacts** | 25-cyberchef, 33-binwalk, 57, 58, 59, 60, 61 have no `exercise/` dir → not runnable end-to-end. `samples_gen` only fills artifacts that a README references, and these READMEs reference none. | High |
| 3 | **Learning-paths overlay is stale AND clobber-prone** | The `## Learning paths` table in INDEX.md covers only 01–56 — modules **57–61 are orphaned from every path**. Worse: `build_index()` does **not** emit that table, so the next index regen silently **deletes** it. Navigation is not reproducible. | High |
| 4 | **Numbering is non-contiguous & OS-interleaved** | NN runs 01–11, 20–26, 32–41, 47–51, 57–60 (Linux) and 12–19, 27–31, 42–46, 52–56, 61 (Windows). "Work in NN order" bounces between VMs and skips ranges. Cosmetic, but confusing. | Medium |
| 5 | **Detection content is static, not a lifecycle** | Modules ship real Sigma/YARA but never *validate* a rule fires, tune against a noisy baseline, or map ATT&CK coverage. Half the detection-engineering skill is untaught. | Medium |
| 6 | **Answer keys are prose, not gradeable** | No standardized staged hints or machine-checkable "gold" answer for self-grading. | Medium |
| 7 | **Adapter cruft** | 34 stale `cyberlab_enrich_gen.py.bak-*` files in the loop's adapters dir. Housekeeping. | Low |
| 8 | **Empty top-level `samples/`** | Only `.gitkeep`; real artifacts live per-module in `exercise/`. Either remove or repurpose as a shared artifact pool. | Low |

**Reorg decision — do NOT renumber.** The repo is public; NN values are stable URLs and
learners bookmark them. Renumbering breaks links for cosmetic gain. Research on curriculum
design says the fix is a **phase-ordered track overlay**, not new IDs (SANS FOR508/FOR610
sequence by investigative phase, not by tool — see §3). So we keep NN as stable module IDs
and add a navigable phase spine on top.

---

## 2. Research basis (how the best DFIR/RE programs are built)

Sourced from SANS FOR508/FOR610/FOR500/FOR498, MITRE ATT&CK / Atomic Red Team, The DFIR
Report, Malware-Traffic-Analysis.net, CyberDefenders, Antisyphon/BHIS, Zero2Automated, and
CTF-education research. Load-bearing findings:

- **Sequence by investigative phase, not tool.** FOR508 moves "from initial detection toward
  deeper forensic examination" and ends in an integrated enterprise-intrusion capstone;
  FOR610 scaffolds Fundamentals → code reversing → docs/scripts → in-depth (unpacking, .NET,
  fileless) → self-defending malware → CTF tournament. Teach the *tool in service of an
  investigative question*, never tool-syntax-first.
  ([FOR508](https://www.sans.org/cyber-security-courses/advanced-incident-response-threat-hunting-training),
  [FOR610](https://www.sans.org/cyber-security-courses/reverse-engineering-malware-malware-analysis-tools-techniques))
- **Runnable labs without live malware.** Community standard = benign/simulated artifacts:
  EICAR for AV plumbing; **Atomic Red Team + Sysmon** to generate real-but-safe ATT&CK-tagged
  telemetry; `infected`-password defanged zips for any real capture (MTA convention). Ship the
  *artifacts a sample leaves behind* (memory/EVTX/pcap/hive), not the binary.
  ([MTA](https://www.malware-traffic-analysis.net/about.html),
  [Atomic Red Team](https://fourcore.io/blogs/detection-engineering-with-mitre-engenuity-atomic-red-team))
- **Detection engineering is a 6-phase lifecycle** (requirements → triage → baseline →
  author → **validate** → deploy/maintain), practiced as detection-as-code (Git + PR + CI that
  asserts known-bad matches / known-good doesn't).
  ([Kraven DE lifecycle](https://kravensecurity.com/detection-engineering-lifecycle/))
- **Assess by doing.** GIAC GCFA/GREM use CyberLive performance tasks on real data; the best
  courses end in an integrated capstone / CTF, not a quiz. A module is "complete" when the
  learner *produces* a deliverable (timeline, extracted config, firing rule) checkable against
  a gold answer, with staged hints. ([CTF design](https://ceur-ws.org/Vol-4180/Paper8.pdf))
- **Failure modes to avoid:** static/outdated IOCs & deprecated MITRE IDs, completion-over-skill
  quizzes, tool-tutorial-without-tradecraft, synthetic-only scenarios, and **LLM-generated
  bloat/fabricated specifics** — mitigated by *retrieving* real signatures (SigmaHQ/Neo23x0/
  MITRE) instead of generating them. (This repo already does the retrieval mitigation.)

---

## 3. Reorganization: the phase-ordered learning track (overlay, no renumber)

All 61 modules are assigned to one of **7 tracks** that sequence a zero-knowledge learner from
foundations to integrated investigation and detection engineering. NN stays as the stable ID;
the track is the *recommended path*. Emitted into INDEX.md by `build_index()` so it is
reproducible and 57–61 can never orphan again.

| Track | Theme (investigative phase) | Modules (NN) |
|---|---|---|
| **T1** | Foundations & acquisition | 57, 01, 05, 22, 06, 02, 04, 03, 07 |
| **T2** | Artifact-type analysis | 20, 23, 24, 58, 59, 25 |
| **T3** | Malware triage & static RE | 08, 32, 34, 33, 30, 42, 43, 12, 35, 46, 27, 45, 14 |
| **T4** | Dynamic & advanced RE | 15, 13, 28, 44, 16, 17, 31, 61, 39, 09, 29, 19, 38 |
| **T5** | Documents & detection authoring | 10, 36, 37, 18, 21 |
| **T6** | Offense / attacker tradecraft | 11, 26, 40, 41, 60 |
| **T7** | Integrated investigations (capstones) | 47, 48, 49, 50, 51, 52, 53, 54, 55, 56 |

Each module also gains a **"Related modules"** footer (already present on most) that should link
its track predecessor/successor, forming the prerequisite DAG.

---

## 4. Module Definition of Done (audit checklist for all 61)

A module is **complete** when it has all of:

1. **Investigative objective** stated first (question-led, not tool-led).
2. **12-section contract** passes the validator.
3. **Runnable artifact** in `exercise/` (benign; EICAR/ART-generated/defanged as appropriate).
4. **Produced deliverable** — the learner makes something (timeline, extracted C2 IP, firing rule).
5. **Gold answer** — a machine-checkable expected result for self-grading, plus staged hints
   (nudge → technique link → full solution).
6. **Real detection content** — retrieved Sigma/YARA (not generated) where the topic supports it;
   honest repo/doc links where it doesn't (e.g. acquisition).
7. **Real-world grounding** — a case study tied to a real intrusion + named actor + current
   (non-deprecated) MITRE technique IDs.
8. **Track placement** — assigned to a T1–T7 track with prereq links.

---

## 5. Prioritized improvement roadmap (for the forever-loop)

Ranked by training-value impact; the top 4 are the near-term backlog.

1. **Deepen the 4 thin modules (57–60) to parity** via retrieval-grounded content (real
   guided-walkthrough depth + SOC/attacker tradecraft), not LLM padding. Add a signatures
   section + exercise artifact to 57. *(Finding 1,2)*
2. **Close the runnable-lab gap** — give the 7 artifact-less modules (25, 33, 57–61) a referenced
   `exercise/` artifact, then run `samples_gen`. Prefer Atomic-Red-Team/Sysmon-style benign
   telemetry for the log/AD modules. *(Finding 2)*
3. **Ship the phase-track overlay + DAG in INDEX** (this doc's §3) and fix the clobber bug so
   navigation is reproducible and 57–61 are never orphaned. *(Finding 3)*
4. **Turn Sigma/YARA into a validated DE lifecycle** — each detection module: author → validate
   the rule fires against the provided artifact → note a tuning/false-positive consideration →
   map to an ATT&CK Navigator layer. *(Finding 5)*
5. **Standardize answer keys** — staged hints + a gold machine-checkable answer per module. *(Finding 6)*
6. **Add integrated capstones** at track boundaries (full LAB-LINUX intrusion; full LAB-WINDOWS
   unpack→config-extract) that force combining multiple tool modules. *(research Q4)*
7. **Enforce the Definition of Done (§4)** as a loop gate; audit all 61 against it each pass.
8. **Housekeeping** — archive the 34 stale enrich `.bak` files; decide `samples/`'s fate. *(Finding 7,8)*

**Guardrails (unchanged):** real malware never; benign/EICAR/ART only. Retrieve real
signatures — never LLM-generate them (`cyberlab_enrich_gen` stays disabled: it fabricates).
Free keys loop-only. Validate every module + keep the tree contract-clean before commit.
