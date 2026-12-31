# Haris ONE + Heliox v7.0 — Open-Source Launch & Growth Kit

> Grounded strictly in verified repository facts (`.agents/product-marketing.md`).  
> Never quote synthetic offline taxonomy results as live GPT/Claude/Gemini numbers — only publish live LLM numbers after running `--live-agentdojo` with real API keys and saving the output logs.

---

## Pre-Launch Go-Live Checklist (Do in Order)

1. **Enable PyPI Trusted Publishing (OIDC, PEP 740) for `haris-one`:**
   - Log into `https://pypi.org/manage/account/publishing/`
   - Add a **Pending Publisher**:
     - PyPI Project Name: `haris-one`
     - Owner: `youssef-m-zayed`
     - Repository: `haris-heliox`
     - Workflow name: `release-slsa-pypi.yml`
     - Environment name: *(leave blank unless you add an environment to the workflow)*
   - Tag and push when ready to ship:
     ```bash
     git tag -a v6.5.0 -m "Haris ONE + Heliox v6.5.0"
     git push origin v6.5.0
     ```
   - After PyPI confirms publish, every user can run **zero-install** from anywhere:
     ```bash
     uvx haris-one scan --auto-discover
     uvx haris-one demo
     uvx haris-one heliox-doctor
     ```

2. **Run Real Live AgentDojo Numbers (Before Show HN / Reddit Push):**
   - If you want live third-party model numbers (e.g., `gpt-4o-mini` or `gemini-2.5-flash`) for your launch post:
     ```bash
     pip install agentdojo
     export OPENAI_API_KEY=...
     python bench/run_agentdojo.py --live-agentdojo --model gpt-4o-mini --suites workspace banking slack travel --logdir ./live_logs --json > live_agentdojo_results.json
     ```
   - Commit the raw summary log or link a Gist so HN/Reddit engineers can audit every task score.

3. **Record a 20-Second Terminal Demo (`.gif` / MP4 at top of README):**
   - Run `python examples/viral_arena_demo.py` + `python -m cli.haris_cli scan --path .` + `python -m cli.haris_cli studio --workspace .` (show `/heliox` Console + `PREEMPT`).
   - Drop the GIF above the Quickstart fold in `README.md`.

4. **GitHub Repository Settings:**
   - Set **Topics:** `mcp`, `ai-security`, `prompt-injection`, `computer-use`, `sarif`, `owasp-agentic`, `android-adb`, `merkle-tree`, `python`, `rust`
   - Upload a 1280×640 **Social Preview** showing `haris scan --sarif` + `12 Guarded PC/Android MCP Tools`.

---

## Launch Post 1 — Show HN (Technical, Zero-Hype)

**Title options:**
- `Show HN: Haris + Heliox – Local PC/Android MCP operator with zero-dep safety kernel (MIT)`
- `Show HN: Zero-dep OWASP ASI01–ASI10 SARIF scanner + safe MCP runtime in Python stdlib`

**Body:**
> Hi HN — I built **Haris ONE + Heliox** (`dependencies = []`, Pure Python 3.10+ stdlib, MIT).
>
> **Why I built it:** Giving coding agents or computer-use models unmediated MCP tools turns any poisoned tool description (`<IMPORTANT>`), plaintext key in `~/.cursor/mcp.json`, or untrusted email/notification into silent exfiltration or RCE (for instance, `CVE-2026-161875` in unsanitized ADB `launch_app()` wrappers, or the `29.6%` restriction-spirit violation rate noted in OpenAI's GPT-6.1 Terra System Card Addendum).
>
> Rather than asking the LLM nicely in a system prompt, Haris sits **outside** the model context and mediates side effects deterministically, alongside **Heliox** (a 12-tool local Desktop + Android ADB + Workspace operator):
>
> 1. **30-second scanner (`haris scan --auto-discover --sarif out.sarif`):** AST-analyzes Python/JS agent code + MCP configs (`mcp.json`, Cursor, Windsurf, Claude Desktop, Codex) mapped to **OWASP Top 10 for Agentic Applications (ASI01–ASI10)**, emitting OASIS SARIF v2.1.0 (plus a zero-dep composite GitHub Action & `.pre-commit-hooks.yaml`).
> 2. **Drop-in MCP Gateway (`haris wrap` / `haris mcp-proxy`):** SHA-256 pins `tools/list` schemas against rug pulls, preserves 64-bit integer JSON-RPC IDs (`> 2^53`), injects secrets only to allowlisted HTTPS hosts (`{{HARIS_SECRET:...}}`), and returns non-retriable `POLICY_DENIED_DO_NOT_RETRY` errors so agents stop probing bypasses.
> 3. **Heliox 12-Tool Stdio MCP Server & Console (`haris heliox-mcp` / `/heliox`):** Exposes guarded workspace read/grep/patch + SHA-256 rollback, Android UIAutomator XML tree & ADB taps (with banking/OTP `NeverWindowGuard` checked *before* ADB spawns), OTP redaction, RFC 8785 JCS + RFC 9162 Merkle ProofChain receipts, and instant Human Preempt.
> 4. **Dual-Core AI + AgentDojo Adapter (`integrations/agentdojo_adapter.py`):** AST RepoMap, Cascading Model Router, SQLite BM25 episodic memory, Durable Replay, and CaMeL/DRIFT goal-grounded parameter pinning so external side-effect recipients not present in the trusted user prompt are blocked after untrusted tool outputs enter context.
>
> **Honest limits:** Haris is a deterministic policy/gateway/receipt/rollback layer, not a full VM hypervisor — if an attacker spawns code bypassing Haris entirely, Haris won't intercept it. The Rust/PyO3 core (`rust/haris-core`) compiles and passes `cargo test` in CI, while the default Python package remains pure stdlib (`rust_core=False` unless compiled).
>
> You can try the 4-act attack-vs-defense arena in 10 seconds with zero pip installs:
> `git clone https://github.com/youssef-m-zayed/haris-heliox && cd haris-heliox && python examples/viral_arena_demo.py`
>
> Happy to answer questions on the DRIFT taint/grounding trade-offs, SARIF fingerprinting, or RFC 9162 canonical proofs!

---

## Launch Post 2 — X / Twitter Thread (6 Posts)

**1/6**
Everyone is giving Cursor, Claude, and desktop agents shell + MCP + ADB access.
Meanwhile `.cursor/mcp.json` files are full of plaintext `sk-` keys, unpinned `npx -y` servers, and tool descriptions anyone can poison via an email or web page.

So we open-sourced **Haris ONE + Heliox (v6.5, MIT, zero dependencies)** 🧵👇

**2/6**
Before trusting any MCP server on your machine or CI:
`python -m cli.haris_cli scan --auto-discover --sarif haris.sarif`

- AST-checks agent code + scans Cursor/Claude/Windsurf/Codex configs
- Maps findings to OWASP Agentic Top 10 (ASI01–ASI10)
- Drops straight into GitHub Code Scanning (`uses: youssef-m-zayed/haris-heliox@v6`)

Zero pip installs. Pure Python stdlib.

**3/6**
Then **Heliox** gives any LLM ($0/mo — Ollama, Gemini, Claude, OpenAI) 12 Haris-guarded Stdio MCP tools across **PC + Android ADB + Workspace**:
- `NeverWindowGuard` blocks banks, wallets & `B A N K` spacing tricks *before* ADB or GUI clicks run
- Notification reads redact 4–8 digit OTPs automatically
- Every edit gets **SHA-256 Undo** + **RFC 9162 Merkle receipts**

**4/6**
Watch what happens when an indirect prompt injection (base64, Bidi Unicode, or zero-keyword parameter hijack) hits your agent:
Haris's **DRIFT + Goal-Grounded Gate** blocks the ungrounded `send_money` / `send_email` call *before* execution while keeping legitimate user actions untouched.

Verify locally in 9ms: `python bench/run_agentdojo.py`

**5/6**
Bonus: run `python -m cli.haris_cli studio --workspace .` and open `/heliox`:
- Live Human-in-the-Loop **⏹ Preempt** kill switch
- One-click **↩ SHA-256 Undo**
- Cryptographically verified Merkle ProofChain tail
- `heliox-doctor` preflight check for Windows/macOS/Linux + ADB

**6/6**
No lock-in, no SaaS proxy, `dependencies = []`, Pure MIT.

Try the 10-sec demo:
`python examples/viral_arena_demo.py`

Star + inspect the code: https://github.com/youssef-m-zayed/haris-heliox

---

## Launch Post 3 — Reddit (`r/LocalLLaMA` & `r/netsec`)

- **`r/LocalLLaMA` angle:** Run free local desktop + Android ADB + coding workflows with Ollama / Gemini / Claude via 12 Stdio MCP tools + AST RepoMap + Cascading Router + SHA-256 rollback, with zero $200/mo subscriptions and zero dependencies.
- **`r/netsec` angle:** Concrete engineering breakdown of OWASP Agentic ASI01–ASI10 static + runtime defenses: why `POLICY_DENIED_DO_NOT_RETRY` stops LLM probing loops, preserving >2^53 64-bit JSON-RPC IDs (`stacklok/toolhive#7519`), RFC 8785 canonical JSON + RFC 9162 binary Merkle proofs, and SARIF 2.1.0 CI integration.

---

## Bilingual Community Pitch (Egyptian Arabic — للانتشار في مجتمعات المطورين العرب)

**"ليه تدي الـ AI صلاحية يمسح ملفاتك أو يسرب مفاتيحك من غير فرامل؟"**

أطلقنا **Haris ONE + Heliox v6.5** (أوبن سورس Pure MIT ومجاني `$0/mo` وبدون أي مكتبات خارجية):
- **Heliox:** مشغّل للكمبيوتر وموبايل أندرويد (ADB) ومساحة الكود عبر **12 أداة MCP** ولوحة تحكم `/heliox` بتشتغل مع أي نموذج (Ollama محلي أو Gemini أو Claude أو OpenAI).
- **Haris ONE:** نواة حراسة حتمية تحت كل خطوة — بتمنع شاشات البنوك والـ OTP قبل ما تلمسها (حتى لو اتكتبت `B A N K` بمسافات أو حروف مخفية)، بتقفل `mcp.json` بـ **SHA-256 Pins** ضد الـ Rug Pulls، وبترجع أي تعديل في ثانية (**SHA-256 Undo**) مع سجل إثبات تشفيري **Merkle ProofChain**.
- وميزتها السريعة لأي مشروع: أمر واحد **`haris scan --sarif out.sarif`** أو **GitHub Action** يفحص ملفات الـ MCP وكود الـ Agent ضد **OWASP Agentic Top 10** ويرفع التنبيهات مباشرة على GitHub!
