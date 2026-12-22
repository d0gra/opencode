---
name: oscp-reporting
description: Use during and after an OSCP/OSCP+ exam-prep run to capture scoring-valid proof, keep a disciplined findings log, and assemble the OffSec-formatted report package.
---

# OSCP Evidence & Reporting Discipline

## Proof capture (scoring-critical)
- Grab `local.txt` and `proof.txt` from an **interactive shell on the target**, not a web shell — web-shell proof scores **zero**.
- One screenshot must show, together: the flag value beside the command that read it, AND the host's IP from the same session.
  - Linux: `cat /root/proof.txt; ip addr` (or `hostname -I`).
  - Windows: `type C:\Users\Administrator\Desktop\proof.txt & ipconfig`.
- Capture a real screen image; a flag pasted into a text editor and "rendered" may not count.

## Findings log (log as you go)
You cannot re-exploit after the clock stops, so record each finding the moment it works:
- Title, target IP/host, exact commands run, key output, impact, remediation.
- Save exploit source URL and note every modification you made (you must highlight changes in the report).
- Timestamp and screenshot each step; name files by target so reassembly is trivial.

## Report (OffSec format, due ~24h after exam ends)
1. Executive summary + scope & methodology.
2. Per-machine attack narrative: step-by-step from recon → foothold → privesc, with the AD chain and a pivot/network diagram where machines are chained.
3. Per-finding PoC: screenshots, the exact commands, and impact.
4. Exploit references: source URLs plus **your highlighted modifications**.
5. Appendices (extra output, wordlists, scripts).

## Packaging
- Export the report to **PDF**, place it inside a **.7z** archive.
- Follow OffSec's exact file-naming convention (e.g. `OSCP-OS-XXXXX-Exam-Report`).
- Generate and record the **MD5/checksum** for the archive and submit per instructions.

## Integrity
- Never fabricate output, flags, or screenshots.
- Report only what the findings log actually contains — if it is not logged with evidence, it did not happen.

Sources: adapted from the operator's Hanes methodology and public references (SnailSploit/Claude-Red MIT, santosomar/ethical-hacking-agent-skills Apache-2.0); techniques only, no code copied.
