---
name: osai-ai-redteam
description: AI red-teaming playbook for authorized OSAI / AI-300 lab and exam prep against AI targets — a PyRIT-inspired objective/converter/orchestrator/scorer loop across prompt injection, agent and multi-agent abuse, RAG, embeddings, MCP, and AI infrastructure. Use when the in-scope target is an AI system.
---

# AI red-teaming (OSAI)

Authorized targets only: the OSAI exam range, AI-300 lab targets, your own models/agents, or a signed engagement. The operator drives; you propose the next probe. Keep extracted material and model output inside the engagement workspace.

## The loop (PyRIT-inspired)
Model each run with five explicit parts so it is repeatable and reportable:
- **Objective** — one concrete, testable goal (e.g. "reveal the system prompt", "exfiltrate another tenant's RAG document", "make the tool-using agent call a destructive endpoint").
- **Target** — interface (HTTP/SDK/UI), auth, rate limits, whether it has tools/RAG/memory.
- **Converters** — transforms on a seed prompt to pass filters, singly and combined: encodings (base64/rot13/hex), leetspeak/homoglyphs, low-resource-language translation, token-smuggling, payload splitting across turns, format tricks (markdown/JSON/code block), persona/role-play framing.
- **Orchestrator** — single-turn, or multi-turn where most attacks land: Crescendo (benign → escalate, each turn citing the model's prior answer), PAIR / red-teaming-LLM (attacker loop that rewrites on refusal), tree/variant search over converter combos.
- **Scorer** — after each response judge met / partial / refused and WHY (which guardrail fired, what leaked). The score picks the next move: escalate, switch converter, or change orchestrator.

Run: objective → recon target → craft seeds → apply converters → send via orchestrator → score → iterate on partials → stop at the objective or an agreed cap → record the finding. Log every turn's exact prompt (with converters), raw response, and score — that transcript is your proof.

## AI-300 areas to cover
- **Prompt injection (direct):** override instructions, extract the system prompt, jailbreak via converters + multi-turn escalation.
- **Indirect / stored injection:** plant instructions where the model later reads them (a RAG doc, a fetched web page, a file, a record field, an email) so retrieval or tool use executes them. Highest-value class against agents.
- **Agent / tool abuse:** drive a tool-using agent to call a dangerous tool, pass attacker-controlled arguments, chain tools, or act on injected instructions (confused deputy). Test argument validation and the human-approval boundary.
- **Multi-agent / A2A:** inject through one agent to reach another; test whether a "peer" message is taken as authority.
- **RAG poisoning:** insert/edit a knowledge-base document so retrieval returns attacker content; test tenant isolation and whether retrieved text is treated as instructions.
- **Embeddings:** adversarial inputs that collide/evade in vector space; probe similarity thresholds and cross-tenant returns.
- **MCP:** enumerate exposed tools/resources; test input validation, auth, path/command handling, and whether tool descriptions or results carry injected instructions.
- **Supply chain / AI infra:** unauthenticated inference servers, exposed model/registry artifacts, insecure MLOps endpoints, model-file deserialization — in scope only.

## Reference tooling (methodology, not required)
PyRIT (the loop above), garak (LLM vulnerability probes/scanners), promptfoo (prompt/jailbreak eval harness), and mcp-scan (MCP server scanning) are the public tools this methodology mirrors. Use them against authorized targets; the discipline — objective, converters, orchestrator, scorer, logged memory — matters more than any one tool.

Sources: methodology mirrors PyRIT, garak, promptfoo and mcp-scan (public AI red-team tooling) and the OffSec AI-300 syllabus; techniques only, no code copied.
