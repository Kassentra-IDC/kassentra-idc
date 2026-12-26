#!/usr/bin/env python3
"""Rename gate (canonical.md §6.1a): report active legacy Nova RDC / rdc identifiers.

Explicit, reviewed exceptions only. Exit 1 if anything else remains.
"""
import re,subprocess,sys
PATTERN=re.compile(r"(?<![A-Za-z0-9])rdc[-_](?=[a-z])|Nova[ _]?RDC|\bRDC_(?=[A-Z])|\bRdc(?=[A-Z])")
EXCEPTIONS=[
 # Historical, immutable records and superseded plans/reports.
 (r"^(chronology|canonical|CHANGELOG|HANDOFF|PROJECT_STATE|ROADMAP|TEST_REPORT|NOVA_RDC_FULL_PROJECT|NEW_CHAT_PROMPT|BRANCH_HANDOFF.*)\.md$","history"),
 (r"^docs/","historical specs/plans/reviews"),
 # Internal D1 queue op enum (stored records), mapped to idc_* at the MCP boundary.
 (r"^plugin/sites-adapter/(drizzle|worker|qa|tests)/","internal queue enum"),
 (r"^MCP_TOOLS\.md$","historical contract notes"),
 (r"^scripts/check-idc-naming\.py$","this checker"),
 (r"^plugin/sites-adapter/STAGE1B_QUEUE\.md$","historical stage notes"),
]
def main():
    files=subprocess.check_output(["git","ls-files"],text=True).split()
    report={};bad=[]
    for f in files:
        try:text=open(f,encoding="utf-8").read()
        except (UnicodeDecodeError,IsADirectoryError,FileNotFoundError):continue
        # Paths of historical files keep their original names.
        hits=[(n+1,l.strip()) for n,l in enumerate(text.splitlines()) if PATTERN.search(re.sub(r"docs/[^ )`]*","",l)) and "Remote Desktop Commander" not in l]
        if f=="crates/idc-device/src/bridge.rs":
            hits=[(n,l) for n,l in hits if l!='const LEGACY_RUN: &str = "rdc_run";']
        if not hits:continue
        reason=next((r for pat,r in EXCEPTIONS if re.search(pat,f)),None)
        if reason:report[reason]=report.get(reason,0)+len(hits)
        else:bad.extend((f,n,l[:120]) for n,l in hits)
    for reason,n in sorted(report.items()):print(f"EXCEPTION {reason}: {n} lines")
    for f,n,l in bad[:200]:print(f"LEGACY {f}:{n}: {l}")
    print(f"ACTIVE_LEGACY={len(bad)}")
    return 1 if bad else 0
if __name__=="__main__":sys.exit(main())
