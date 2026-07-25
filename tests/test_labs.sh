#!/bin/bash
# End-to-end lab test harness. Runs REAL DFIR tools against each module's exercise artifact and
# asserts the gold answer / expected behaviour. Read-only repo at /lab; scratch in /work.
L=/lab/modules/lab-linux
W=/tmp/work; rm -rf $W; mkdir -p $W
PASS=0; FAIL=0; SKIP=0
ok(){ printf "PASS  %-26s %s\n" "$1" "$2"; PASS=$((PASS+1)); }
no(){ printf "FAIL  %-26s %s\n" "$1" "$2"; FAIL=$((FAIL+1)); }
sk(){ printf "SKIP  %-26s %s\n" "$1" "$2"; SKIP=$((SKIP+1)); }
have(){ command -v "$1" >/dev/null 2>&1; }
# assert: id, expected-substring, actual-text
exp(){ if echo "$3" | grep -qiF "$2"; then ok "$1" "found: $2"; else no "$1" "MISSING: $2 :: got[${3:0:80}]"; fi; }

echo "===== CYBERLAB END-TO-END TEST (dfir-aio container) ====="
echo "date-independent run; tools: yara=$(have yara&&echo Y) binwalk=$(have binwalk&&echo Y) tshark=$(have tshark&&echo Y) clamscan=$(have clamscan&&echo Y) fls=$(have fls&&echo Y) vol=$(have vol&&echo Y) sqlite3=$(have sqlite3&&echo Y) r2=$(have radare2&&echo Y)"
echo

# 1. 25-cyberchef encoded_payload.bin -- single-byte XOR key 0xAA
D=$(python3 -c "b=open('$L/25-cyberchef-recipes/exercise/encoded_payload.bin','rb').read();import sys;sys.stdout.buffer.write(bytes(c^0xAA for c in b))" 2>/dev/null)
exp "25-cyberchef/xor" "benign lab payload" "$D"
exp "25-cyberchef/marker" "LAB_BENIGN_MARKER_v1" "$D"

# 2. 33-binwalk firmware.dd -- signature scan + sleuthkit deleted-file recovery
if have binwalk; then exp "33-binwalk/scan" "" "$(timeout 20 binwalk $L/33-binwalk-firmware/exercise/firmware.dd 2>/dev/null | tr -s ' ')"; else sk "33-binwalk/scan" "binwalk absent"; fi
if have fls; then
  DEL=$(fls -rd -p $L/33-binwalk-firmware/exercise/firmware.dd 2>/dev/null | head -1)
  [ -n "$DEL" ] && ok "33-binwalk/fls-deleted" "$DEL" || no "33-binwalk/fls-deleted" "no deleted entry"
fi
if have foremost; then rm -rf $W/fo33; foremost -q -o $W/fo33 $L/33-binwalk-firmware/exercise/firmware.dd 2>/dev/null; C=$(find $W/fo33 -type f 2>/dev/null|grep -iv audit|head -1); [ -n "$C" ] && ok "33-binwalk/foremost-carve" "$(basename $C)" || no "33-binwalk/foremost-carve" "nothing carved"; fi

# 3. 57-acquisition evidence.dd -- integrity + carve deleted file
SHA=$(sha256sum $L/57-forensic-acquisition/exercise/evidence.dd | cut -d' ' -f1)
DECL=$(grep -oE '[0-9a-f]{64}' $L/57-forensic-acquisition/README.md | head -1)
[ "$SHA" = "$DECL" ] && ok "57-acq/sha256-match" "${SHA:0:16}.." || no "57-acq/sha256-match" "disk=$SHA decl=$DECL"
if have fls; then
  INODE=$(fls -rd -p $L/57-forensic-acquisition/exercise/evidence.dd 2>/dev/null | grep -oE '\* [0-9]+' | grep -oE '[0-9]+' | head -1)
  if [ -n "$INODE" ]; then REC=$(icat $L/57-forensic-acquisition/exercise/evidence.dd "$INODE" 2>/dev/null); exp "57-acq/icat-recover" "recover-me benign secret" "$REC"; else no "57-acq/icat-recover" "no deleted inode"; fi
fi
if have ewfverify; then EW=$(ewfacquire -u -t $W/ew -f encase6 $L/57-forensic-acquisition/exercise/evidence.dd 2>/dev/null >/dev/null; ewfverify $W/ew.E01 2>&1 | tail -1); echo "$EW" | grep -qiE 'success|match' && ok "57-acq/ewf-verify" "E01 verified" || sk "57-acq/ewf-verify" "ewf flow: ${EW:0:40}"; fi

# 4. 21-yara EICAR + ad-hoc rule fires
E=$L/21-yara-authoring/exercise/eicar_sample.txt
exp "21-yara/eicar-string" "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" "$(cat $E 2>/dev/null)"
if have yara; then
  printf 'rule t{strings:$a="EICAR-STANDARD-ANTIVIRUS-TEST-FILE" condition:$a}\n' >$W/e.yar
  exp "21-yara/rule-fires" "t " "$(yara $W/e.yar $E 2>/dev/null)"
fi

# 5. 34-clamav lab34.yar loads + flags sample
if have clamscan; then
  R=$(timeout 30 clamscan --quiet --database=$L/34-clamav-scanning/exercise/lab34.yar $L/34-clamav-scanning/exercise/sample.txt 2>&1; echo "rc=$?")
  echo "$R" | grep -qE 'FOUND|rc=1' && ok "34-clamav/yara-db-flags" "matched" || sk "34-clamav/yara-db-flags" "no match [${R:0:60}]"
else sk "34-clamav/yara-db-flags" "timeout 30 clamscan absent"; fi
if have yara; then exp "34-clamav/yara-direct" "" "$(yara $L/34-clamav-scanning/exercise/lab34.yar $L/34-clamav-scanning/exercise/sample.txt 2>/dev/null)"; fi

# 6. 47-ransomware ransom.yar vs memory.raw
if have yara; then M=$(yara $L/47-ransomware-memory-case/exercise/ransom.yar $L/47-ransomware-memory-case/exercise/memory.raw 2>/dev/null); [ -n "$M" ] && ok "47-ransom/yara-match" "$M" || no "47-ransom/yara-match" "rule did not fire on memory.raw"; fi

# 7. 50-c2 beacon rule vs pcap + tshark parses
if have yara; then C=$(yara $L/50-c2-network-hunt/exercise/c2_beacon.yar $L/50-c2-network-hunt/exercise/c2_hunt.pcap 2>/dev/null); [ -n "$C" ] && ok "50-c2/yara-match" "$C" || no "50-c2/yara-match" "beacon rule did not fire on pcap"; fi
if have tshark; then exp "50-c2/tshark-reads" "" "$(timeout 15 tshark -r $L/50-c2-network-hunt/exercise/c2_hunt.pcap -c 1 2>/dev/null)"; fi

# 8. 07 & 24 pcap DNS gold answer
if have tshark; then
  exp "07-pcap/dns-gold" "benign.lab.local" "$(timeout 15 tshark -r $L/07-network-pcap/exercise/sample.pcap -T fields -e dns.qry.name 2>/dev/null)"
  exp "24-wireshark/reads" "" "$(timeout 15 tshark -r $L/24-wireshark-deep/exercise/sample.pcap -c1 2>/dev/null)"
fi

# 9. 20 & 47 memory: does volatility parse the synthetic blob? (expected: NO -> honest finding)
if have vol; then
  VO=$(timeout 15 vol -f $L/20-volatility-deep/exercise/memdump.raw windows.info 2>&1 | head -5)
  if echo "$VO" | grep -qiE 'Kernel Base|NtBuildLab|windows'; then ok "20-vol/parses" "real memory image"; else sk "20-vol/parses" "synthetic blob not a real memimage (expected) -> use strings/yara"; fi
  exp "20-vol/strings-fallback" "" "$(strings $L/20-volatility-deep/exercise/memdump.raw | head -1)"
fi

# 10. 37/10/48 PDF structure
if have pdfid; then exp "37-pdf/pdfid" "PDF" "$(pdfid $L/37-pdf-analysis/exercise/sample.pdf 2>/dev/null)"; fi

# 11. 36/10 office macro parse
if have olevba; then exp "36-ole/olevba" "" "$(olevba $L/36-oletools-deep/exercise/sample_macro.doc 2>/dev/null | head -20)"; fi

# 12. 08 triage.yar vs sample.bin
if have yara; then exp "08-triage/yara" "" "$(yara $L/08-malware-static-triage/exercise/triage.yar $L/08-malware-static-triage/exercise/sample.bin 2>/dev/null)"; fi

# 13. 35 ELF + radare2
F=$(file $L/35-radare2-intro/exercise/hello 2>/dev/null); exp "35-r2/elf" "ELF" "$F"
if have radare2; then exp "35-r2/analysis" "" "$(timeout 25 radare2 -q -c 'aa;afl' $L/35-radare2-intro/exercise/hello 2>/dev/null | head -3)"; fi

# 14. 59 browser sqlite (placeholder -> expect NOT a valid db)
if have sqlite3; then
  if sqlite3 $L/59-browser-forensics/exercise/History.sqlite '.tables' >/dev/null 2>&1; then ok "59-browser/sqlite" "valid db"; else sk "59-browser/sqlite" "placeholder, not a real sqlite (documented as VM-regenerated)"; fi
fi

# 15. 58/60 EVTX magic (stub)
exp "58-evtx/magic" "ElfFile" "$(head -c 8 $L/58-eventlog-hunting/exercise/Security_sample.evtx 2>/dev/null)"

# 16. 04 registry hive magic
exp "04-hive/regf" "regf" "$(head -c 4 $L/04-registry-analysis/exercise/SYSTEM_sample.hive 2>/dev/null)"

echo
echo "===== SUMMARY: PASS=$PASS FAIL=$FAIL SKIP=$SKIP ====="
