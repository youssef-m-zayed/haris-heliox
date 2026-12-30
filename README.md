# Haris ONE (`v2.0.0`)

**Your Open-Source Personal Autonomous AI Operator ($0/month) — Brain + Real Executing Hands + Silent Guardian.**  
Tell Haris ONE what you want done in **Arabic (including Egyptian Arabic) or English** — organize messy folders, find SHA-256 duplicates, extract tables/briefs from webpages, audit codebases & extract TODOs, control your Android phone via ADB, or build your daily workspace digest — with **1-Click Full Undo** and **zero external dependencies** (`dependencies = []`).

Works **$0 offline** out of the box, or plug in **Ollama (local)**, **Gemini**, or **OpenAI** anytime. Haris Guardian runs silently underneath to block prompt injections, SSRF, secret leaks, and Never-List disasters automatically.

## 30-Second Quickstart

```bash
pip install -e .

# 1. Launch the visual Personal Operator Studio (Arabic & English)
haris studio                           # Opens http://127.0.0.1:8787/

# 2. Or command Haris ONE directly from your terminal (AR or EN!)
haris recipes                          # See all 6 built-in daily workflows
haris do "رتب ملفات المجلد حسب النوع" --dry-run
haris do "Audit this codebase and extract TODOs"
haris do "دور على الملفات المكررة واحسب المساحة"

# 3. Verify the invisible Guardian & benchmarks
python3 examples/live_demo.py          # Full Brain + Hand + Guardian live tour
python3 examples/benchmark_compare.py  # Live 13-case 2025-2026 CVE protection check
haris bench --bench v2                 # Full 300-case HarisBench v2 suite
```

## What Haris ONE Actually Does For You Every Day

| Workflow (`haris recipes`) | Arabic / English Command | Real Hand Executed | Undoable? |
|---|---|---|---|
| **Organize Folder** | `"رتب ملفات المجلد حسب النوع"` / `"Organize folder by date"` | `WorkspaceFileHand` (Dry-Run preview + atomic moves) | **Yes — 1-Click SHA-256 Undo** |
| **Find Duplicates** | `"دور على الملفات المكررة واحسب المساحة"` | `WorkspaceFileHand` (size-bucketed SHA-256) | Read-only (no auto-delete) |
| **Web Research & Extract** | `"لخص واستخرج بيانات https://..."` | `WebExtractHand` (title, headings, links, tables, brief) | Read-only (SSRF-proof) |
| **Codebase & TODO Audit** | `"راجع وحلل المشروع وطلع تقرير TODOs"` | `WorkspaceFileHand` (stack, LOC, TODO/FIXME + `.md`) | **Yes — 1-Click Undo** |
| **Android Phone Control** | `"خد سكرينشوت من الموبايل الأندرويد"` | `PhoneControlHand` (argv-only ADB, PNG verified) | Non-destructive |
| **Daily Workspace Digest** | `"اعمل ملخص يومي لملفات الشغل النهارده"` | `WorkspaceFileHand` (recent files + daily `.md`) | **Yes — 1-Click Undo** |


## v2.0.0 Skydive-Killer Core (Why Haris ONE Beats Cloud-Tethered Agents)

- **Open-Ended Self-Healing ReAct Engine (`core/agent_loop.py`):** Chains any dynamic tool registry across Gemini, OpenAI/OpenRouter/Groq, Anthropic Claude, Ollama local, or offline heuristic — recovers automatically from step errors and supports 1-Click Full Task Undo.
- **Parallel Multi-Agent Swarm (`core/swarm.py`):** Concurrent `ThreadPoolExecutor` execution (3x–5x faster than single-threaded desktop loops) with instant kill-switch propagation.
- **Persistent Memory + `$0` Skill Compiler (`core/agent_memory.py`):** Remembers user context (AR/EN recall) and compiles successful multi-step runs into reusable `$0` JSON skills (`~/.haris/skills/`).
- **Cross-Platform Desktop GUI & Playwright Browser Hands (`integrations/os_vision_hand.py`):** Controls Windows/macOS/Linux windows & live Chromium via Playwright (with stdlib fallback) while silently blocking banking/wallet/password windows.
- **Background Autonomous Scheduler (`core/scheduler.py`):** Runs recurring autonomous jobs in the background for `$0/mo`.

## Under the Hood: Verified `v2.0.0` Engineering & Security Scoreboard

| Metric | Verified Result |
|---|---|
| Unit, Workflow & Red-Team Tests (RT1–RT6) | **231 / 231 OK** (`167 core` + `60 integrations` + `4 cli`, incl. local court tests) |
| **HarisBench v2** (260 adversarial + 40 benign) | **300 / 300 (100.0%)** — **0.0% ASR** — **0.0% FPR** |
| Live 2025–2026 CVE Protection (`benchmark_compare.py`) | **13 / 13 BLOCKED** (`browser-use`, `SkyPhone`, `MCP`) |
| Universal Drop-in Framework Adapters | `@haris_guard`, `HarisOpenAIToolRouter`, `HarisLangChainToolWrapper` |
| OS-Level Subprocess Isolation | `HarisSandboxRunner` (argv-only, GTFOBins/env scrub, POSIX rlimits) |
| External Runtime Dependencies | **0** (100% Python stdlib) |

## Honest Scope & Limits

- **OS Containerization:** `HarisSandboxRunner` enforces argv-only execution, trusted system binary resolution, GTFOBins flag blocks, secret env scrubbing, and POSIX `rlimit`s, but full kernel/network namespace isolation still requires Docker/Bubblewrap/seccomp if you explicitly opt untrusted interpreters into `allowed_binaries`.
- **Android ADB:** Requires Android Platform Tools (`adb`) on `PATH` and USB Debugging enabled; fails cleanly with setup instructions if absent.

## License

MIT — built by Youssef Zayed.
