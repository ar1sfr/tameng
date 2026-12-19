# ADR-003: AI assistance — open-weight models on OpenRouter, data policy and context

| | |
|---|---|
| **Status** | Accepted; amended 2026-12-19 (P1.7 review). The default model is *pending* until the evaluation in P5.4, which will amend this ADR again. |
| **Date** | 2026-12-18 |
| **Decided by** | Project owner |
| **Plan step** | P1.2 |
| **Requirements** | FR-AI-001 … FR-AI-007, NFR-PRIV-001, NFR-PRIV-002, NFR-SELF-001 |

## Context

The spec (FR-AI-*) makes AI assistance part of v1, with these constraints:

- AI is optional and off by default. Every Tameng feature works without it.
- Requests go through OpenRouter, and only to endpoints with Zero Data Retention (ZDR) and no training on the data.
- The user sees a preview of exactly what will be sent before it is sent.
- Secrets are masked before anything leaves the machine.

On top of these, the owner has set two more constraints:

- **Cost.** Tameng is an early-stage personal project with a limited budget.
- **Quality.** Sending only part of the code must not noticeably degrade the quality of the AI's answers.

Facts checked on 2026-12-18 against the OpenRouter documentation ([ZDR](https://openrouter.ai/docs/features/zdr), [provider routing](https://openrouter.ai/docs/guides/routing/provider-selection)) and the public endpoint list (`GET https://openrouter.ai/api/v1/endpoints/zdr`):

1. OpenRouter describes every endpoint's data policy with one of three tiers: **ZDR**, **Safety Retention** (the provider *may retain prompts and responses from any request* for abuse prevention, without training on them), and **Retention and Training**.
2. Setting the request parameter `provider.zdr: true` routes only to ZDR endpoints, **plus Safety Retention endpoints if the account settings allow them**. Self-serve accounts allow Safety Retention unless the owner chooses **"ZDR only"**. The per-request parameter cannot exclude Safety Retention on its own.
3. The public ZDR endpoint list includes per-endpoint `safety_retention`, `quantization`, `pricing` and `tag` (the endpoint slug).
4. Open-weight models are served by many providers at different **quantization** levels. The cheapest endpoints are usually 4-bit (`fp4`, `mxfp4`, `nvfp4`). OpenRouter's documentation notes that quantized models may show degraded performance.
5. Other provider routing parameters exist: `data_collection: "deny"`, `quantizations: [...]`, `max_price: {prompt, completion}` (the request fails if no endpoint is within the price), `order` together with `allow_fallbacks: false` (only the listed endpoints are used), and `require_parameters`.
6. ZDR does not cover tools or plugins that the client enables, such as web search.
7. ZDR lists change over time; endpoints have been removed from them before.

## Decisions

### D1 — Model family: open-weight models

Tameng uses **open-weight models**, mainly for cost, and because a small open-weight model could later be run locally (an idea for after v1, not a commitment). The model remains a configuration value, so the user can choose any model available on OpenRouter.

**Candidates for evaluation** (all four have endpoints that pass the strict policy in D2, as of 2026-12-18):

| Model ID | Why it is a candidate | Strict-eligible endpoints* |
|---|---|---|
| `moonshotai/kimi-k3.1-pro` | Top of several public coding benchmarks | 3 |
| `z-ai/glm-5.3` | Top open-weight model on a coding-agent index; many providers | 5 |
| `deepseek/deepseek-v4.1-flash-1214` | Very low cost; strong in one independent coding test | 16 |
| `qwen/qwen3.8-27b` | Small (27B parameters), a possible future local model | 12 |

\*ZDR, no Safety Retention, quantization fp8 or higher. Public benchmarks disagree, and none of them measures security analysis of Java code, so **the default model is chosen by our own evaluation (D7)** rather than taken from a leaderboard.

### D2 — Data-retention enforcement: three layers

1. **Account settings (owner action).**
   - ZDR enforcement is on in the OpenRouter privacy settings. *The owner reports this is already done.*
   - Safety Retention is set to **"ZDR only"** for both groups ("Google" and "All other models"). *Confirmed by the owner on 2026-12-18.*
2. **Every request** carries:
   ```json
   "provider": {
     "zdr": true,
     "data_collection": "deny",
     "quantizations": ["fp8", "bf16", "fp16", "fp32"],
     "order": ["<endpoint tags selected in layer 3>"],
     "allow_fallbacks": false,
     "require_parameters": true,
     "max_price": { "prompt": <cfg>, "completion": <cfg> }
   }
   ```
3. **Endpoint pre-check in Tameng.** Before an AI session, Tameng downloads the public ZDR endpoint list. This is an anonymous GET that sends no project data. Tameng then keeps only the endpoints that, for the configured model:
   - have `safety_retention == false`;
   - have a quantization in the allowed set;
   - are within the configured price limit.

   The resulting tags are passed as `order`, with fallbacks disabled. **If no endpoint qualifies, Tameng sends nothing** and explains why.

   This layer does not depend on the account setting in layer 1, so a misconfigured account cannot weaken the policy.

Tameng never enables OpenRouter tools or plugins (web search, `:online` model variants, server tools).

### D3 — Quantization

- Default allowed set: `fp8`, `bf16`, `fp16`, `fp32`.
- 4-bit levels and `unknown` are **excluded by default**. `unknown` is excluded because an undisclosed quantization cannot be verified.
- The user may widen the set in configuration. If they do, the request preview states it.
- The evaluation (D7) measures whether 4-bit endpoints are good enough for the chosen model.

### D4 — What is sent: a context pack, never whole files or the repository

For each finding the user chooses to send, Tameng builds a **context pack** locally from the syntax tree (tree-sitter):

| Finding type | Context pack |
|---|---|
| Own code, stage 1 (weak crypto/TLS, XXE, deserialization) | The enclosing method in full, the file's imports, and the class fields used by that method |
| Own code, stage 2 (SQL/JPQL injection, command injection, path traversal, SSRF) | The data-flow path from source to sink: every method along the path, across files, plus any sanitizers or validators on it |
| Dependency (a) and malicious package / repository config (b) | Vulnerability data (ID, description, affected and fixed versions), the dependency path, and the project's call sites of the affected package's API, if any |
| Secrets (c) | Never the secret itself: only its type, file, line, the masked value and the surrounding code with the value masked |

Rules:

- **Masking happens before the pack is built.** Secrets and secret-like values are replaced in the pack. The unmasked value never enters the AI module (FR-AI-005).
- **Preview.** The user sees the exact request body, including the model and endpoint list, before sending (FR-AI-004).
- **No guessing.** The system prompt states that the context is partial. If the model needs more, it must answer `NEED_CONTEXT: <what>` instead of assuming. Tameng then offers to add that specific piece, with a new preview.
- **Size limit.** Packs are capped (default 6,000 input tokens per finding). If a pack would exceed the cap, it is trimmed starting with the code farthest from the finding, and the preview says so.

### D5 — API key

- The key is read **only** from the environment variable `OPENROUTER_API_KEY`.
- It is never read from or written to configuration files, reports or logs.
- It is held in a type whose `Debug` and `Display` output are redacted (the same newtype pattern as `MaskedSecret`).
- OS keychain support may come after v1.

### D6 — Cost controls

All of these are configurable:

- `max_price` per token, enforced by OpenRouter (D2) and by the pre-check.
- Maximum number of findings sent per run (default 10).
- The preview shows an estimated cost before sending; the summary shows the actual cost afterwards, as reported by OpenRouter.
- Reasoning-token output is capped with `max_tokens`. Reasoning tokens are billed as output tokens.

### D7 — Model selection method (run in P5.4)

The evaluation uses the **synthetic fixtures only** (P2.5), never office code. Each fixture finding has a known ground truth.

1. **Tasks:** for each finding the model must:
   - explain the weakness;
   - say whether the finding is a true or false positive, with reasons;
   - propose a fix.
2. **Scoring:** each answer is checked by hand against the ground truth for:
   - correctness of the true/false-positive verdict;
   - accuracy of the explanation;
   - whether the fix is valid;
   - whether the model invents facts.

   Tokens used and cost are recorded for every answer.
3. **Context experiment:** run each candidate with the context pack, and again with the whole file(s), on the same findings. The context pack is accepted when its verdict accuracy is within **5 percentage points** of the whole-file run for the winning model. If it is not, the context-pack rules are improved first.
4. **Quantization experiment:** run the winning model on fp8+ endpoints and on 4-bit endpoints. If the quality difference is within the same threshold, the cheaper endpoints may be allowed by default.
5. **Result:** this ADR is amended with the default model, the evaluation numbers, and the date of the evaluation.

## Initial values

The numeric limits in this ADR are **initial values** (owner, 2026-12-18): a context-pack cap of 6,000 input tokens per finding, at most 10 findings per run, and a 5-percentage-point acceptance threshold. They are reviewed with real measurements during the P5.4 evaluation.

## Consequences

- `tameng-ai` depends on the endpoint list format and on the routing parameters above. If OpenRouter changes them, the pre-check fails closed: nothing is sent.
- Some models may become unavailable under the strict policy as providers change. The user then gets a clear message, not a silent downgrade.
- Some ZDR endpoints use implicit prompt caching, which is an in-memory cache at the provider. OpenRouter counts these endpoints as ZDR. Tameng accepts them and documents this in the privacy notes.
- The open-weight decision lowers cost, but answer quality is not guaranteed until the evaluation in P5.4 has been run.
- The pre-check makes one extra anonymous request to OpenRouter per AI session. This happens only when AI is enabled (NFR-PRIV-001).

## Amendment 1 — 2026-12-19 (P1.7 review: F-3, F-5, F-21)

Source: [review](../reviews/2026-12-19-codex-design-review.md). Approved by the owner.

**A1 — Account prerequisites, stated precisely (F-3).**

- Some controls exist only in the OpenRouter account and cannot be set or verified per request:
  - ZDR enforcement with **"ZDR only"** (Safety Retention excluded);
  - **input/output (prompt) logging disabled**;
  - training opt-out.
- Before the first AI use, `tameng ai check` lists these prerequisites and asks the user to confirm them. The confirmation is stored in the user configuration and repeated when Tameng's prerequisite list changes.
- *The owner confirmed ZDR-only on 2026-12-18, and prompt logging off on 2026-12-19.*

**A2 — Residual retention is documented, not hidden (F-3).** OpenRouter's ZDR policy still allows:

- retention when the account chooses to store prompts (excluded by A1);
- retention of content flagged by CSAM screening, which applies to all traffic including ZDR (announced for 2026-10-27);
- request metadata (e.g. time, model, token counts) under OpenRouter's own policy.

The spec's guarantee (FR-AI-002) is limited to what Tameng can verify. The user documentation states these residual cases.

**A3 — Eligibility is checked before every send, against exact endpoints (F-3). This replaces the "before an AI session" wording in D2 layer 3.**

- The endpoint list is fetched before **each** send, not once per session.
- The `order` list uses the **full endpoint slugs** from the list (provider, variant and region), so a base provider slug cannot match an unintended endpoint.
- If the list cannot be fetched or parsed, or a field Tameng relies on is missing, nothing is sent (fail closed).
- Before AI is used on real project content, the routing behaviour is checked in integration tests that send only synthetic content.

**A4 — Send binding and prompt injection (F-5).** As defined in [ADR-008](0008-trust-boundaries.md) D6: enablement only from the user zone, exact previewed bytes sent, no redirects, no silent retries, untrusted model output, and `NEED_CONTEXT` restricted to a fixed menu of context types within the read roots.

**A5 — Clarifications (F-21).**

- *Eligible models.* A model is eligible only if at least one of its endpoints passes D2 and D3. The candidates and the default are open-weight models (D1). The user may configure another model, but only an eligible one.
- *Whole files.* "Never whole files" in D4 means Tameng never sends files *as such*. A context pack may still cover most of a small file, within the token cap. Sending whole files happens only in the synthetic evaluation (D7), never with project content.
- *Context availability.* Dependency call sites and cross-file data-flow paths are included only when the analysis modules have produced them. Otherwise the context pack says they are not available. The AI module does not run analyses of its own.
- *Budget.* `NEED_CONTEXT` follow-ups count against the per-run limit (D6).
- *Evaluation gate (D7).* The context pack must be within 5 percentage points of the whole-file run on **each** of: verdict accuracy, explanation accuracy, fix validity, and rate of unsupported claims (initial values).
