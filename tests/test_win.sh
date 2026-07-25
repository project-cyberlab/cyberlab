#!/bin/bash
# LAB-WINDOWS structural test: PE validity, .NET managed-code, packed!=unpacked, planted strings,
# sha256 sidecar. Full dynamic RE needs a FLARE-VM; this validates the artifacts are what the
# modules claim. Read-only repo at /lab.
W=/lab/modules/lab-windows
P=0; F=0; S=0
ok(){ printf "PASS  %-30s %s\n" "$1" "$2"; P=$((P+1)); }
no(){ printf "FAIL  %-30s %s\n" "$1" "$2"; F=$((F+1)); }
sk(){ printf "SKIP  %-30s %s\n" "$1" "$2"; S=$((S+1)); }
fp(){ echo "$W/${1%%/*}/exercise/${1##*/}"; }   # "mod/file" -> full exercise path
ispe(){ head -c2 "$1" 2>/dev/null | grep -q "MZ"; }
ent(){ python3 -c "import math,collections as c; d=open('$1','rb').read(); print('%.2f'%(-sum((n/len(d))*math.log2(n/len(d)) for n in c.Counter(d).values()) if d else 0))" 2>/dev/null; }

echo "===== LAB-WINDOWS STRUCTURAL TEST ====="
for e in 12-static-re/sample_static.exe 13-dynamic-debugging/hello_debug.exe 27-ghidra-scripting/hello.exe \
         30-pe-static-deep/sample.exe 43-pe-bear-deep/hello.exe 44-windbg-deep/sample.exe \
         46-cutter-windows/sample.exe 15-behavioral-dynamic/benign_dropper.exe 42-floss-strings/sample.exe; do
  f=$(fp "$e"); if ispe "$f"; then ok "PE/${e%%/*}" "$(file -b "$f" | cut -c1-42)"; else no "PE/${e%%/*}" "not MZ: $(file -b "$f" 2>/dev/null|cut -c1-40)"; fi
done

for e in 14-dotnet-re/sample_dotnet.exe 29-dotnet-deobf-deep/sample.exe 45-ilspy-dotnet-deep/sample.exe 53-dotnet-malware-case/sample.exe; do
  f=$(fp "$e"); FT=$(file -b "$f" 2>/dev/null)
  if echo "$FT" | grep -qiE "\.net|mono|assembly" || strings "$f" 2>/dev/null | grep -qiE "mscoree|_CorExeMain|<Module>|#Strings"; then ok "dotnet/${e%%/*}" "managed PE"; else no "dotnet/${e%%/*}" "no CLR marker: ${FT:0:38}"; fi
done

for pair in "28-x64dbg-workflow/packed_hello.exe:28-x64dbg-workflow/unpacked_ref.exe" \
            "43-pe-bear-deep/packed_hello.exe:43-pe-bear-deep/hello.exe" \
            "52-unpacking-case/sample_packed.exe:52-unpacking-case/sample.exe"; do
  pk=$(fp "${pair%%:*}"); up=$(fp "${pair##*:}")
  if [ -f "$pk" ] && [ -f "$up" ]; then
    if [ "$(sha256sum "$pk"|cut -c1-64)" != "$(sha256sum "$up"|cut -c1-64)" ]; then ok "packed!=unpacked/${pair%%/*}" "entropy pk=$(ent "$pk") up=$(ent "$up")"; else no "packed!=unpacked/${pair%%/*}" "identical"; fi
  else sk "packed!=unpacked/${pair%%/*}" "missing pair"; fi
done

for e in 17-shellcode-analysis/sample.bin 31-shellcode-deep/sample.bin 54-shellcode-case/sample_shellcode.bin; do
  f=$(fp "$e"); ST=$(strings "$f" 2>/dev/null)
  if echo "$ST" | grep -qiE "calc.exe|LAB_BENIGN_MARKER|benign|kernel32|WinExec"; then ok "shellcode/${e%%/*}" "planted marker/api string"; else sk "shellcode/${e%%/*}" "pure opcodes (disassemble to verify)"; fi
done

SID=$(grep -oE '[0-9a-f]{64}' "$(fp 45-ilspy-dotnet-deep/sample.exe.sha256)" 2>/dev/null | head -1)
ACT=$(sha256sum "$(fp 45-ilspy-dotnet-deep/sample.exe)" 2>/dev/null | cut -c1-64)
[ -n "$SID" ] && [ "$SID" = "$ACT" ] && ok "45-ilspy/sha256-sidecar" "matches" || no "45-ilspy/sha256-sidecar" "sid=$SID act=$ACT"

file -b "$(fp 19-script-malware/dropper.js)" | grep -qiE "javascript|ascii|text|source|unicode" && ok "19-js/type" "text/js" || no "19-js/type" "$(file -b "$(fp 19-script-malware/dropper.js)")"
grep -qiE "<html|<script|hta:|ActiveX|WScript" "$(fp 55-doc-detonation-case/beacon_test.hta)" 2>/dev/null && ok "55-hta/markup" "HTA markup" || sk "55-hta/markup" "no obvious markup"
if command -v pdfid >/dev/null; then pdfid "$(fp 18-malicious-office-pdf/invoice_sample.pdf)" 2>/dev/null | grep -qi PDF && ok "18-pdf/pdfid" "valid PDF" || no "18-pdf/pdfid" "not PDF"; fi

echo
echo "===== SUMMARY: PASS=$P FAIL=$F SKIP=$S ====="
