# OSCP / OSAI skills — credits and attribution

The `oscp-*` and `osai-*` skills in this directory, and the OSCP/OSAI modes in
`packages/core/src/plugin/oscp.ts` and `osai.ts`, were written as **original
methodology** for this fork — authorized OSCP/OSAI exam PREPARATION in labs.

Penetration-testing techniques and facts are not themselves copyrightable, and
**no source file or prose was copied verbatim** from any third-party project.
The material was adapted from the operator's own methodology repository and
informed by the public projects below. Each is listed with its upstream licence
so attribution is preserved; because only methodology (not code) was drawn on,
none of these licences attach to these files.

## Sources consulted (methodology only)

OSCP / pentest side:
- The operator's own **Hanes** methodology repository (d0gra/Hanes) — primary source.
- **SnailSploit/Claude-Red** — MIT.
- **santosomar/ethical-hacking-agent-skills** — Apache-2.0.
- **0xSteph/pentest-ai-agents** — MIT.
- **0x0pointer/pentester-opencode** — AGPL-3.0 (OpenCode-native). Methodology
  only was referenced; no AGPL-licensed code was copied, so the AGPL does not
  reach these files. If any file in this fork ever copies code from that project,
  that file must carry its own AGPL-3.0 header and stay separate from this
  MIT/Apache-derived material.
- **zebbern/secops-cli-guides** — no stated licence. Only command techniques
  (facts) were referenced; no files were copied.

OSAI / AI red-team side (methodology the `osai-ai-redteam` skill mirrors):
- **PyRIT** (Microsoft) — the objective / converter / orchestrator / scorer / memory loop.
- **garak** — LLM vulnerability probes.
- **promptfoo** — prompt and jailbreak evaluation.
- **mcp-scan** — MCP server scanning.

## Deliberately NOT bundled

- **transilienceai/communitytools** — failed a supply-chain/security audit.
- **zakirkun/oh-my-open-pentest** — auto-runs tools OffSec bans in the exam,
  which conflicts with this fork's hard block and exam integrity.

## Guardrail

Everything here operates behind the OSCP-mode hard block in `oscp.ts`, which
refuses OffSec exam-banned tools (sqlmap, mass scanners, spoofing/poisoning
tools, the Metasploit console) before they run. No skill instructs the use of
a blocked tool; each gives the manual, allowed alternative.
