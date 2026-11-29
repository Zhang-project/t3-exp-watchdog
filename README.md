# t3-exp-watchdog

**Zero-token, cross-platform (Windows / Linux / macOS) local experiment watchdog with HMAC-SHA256 signed T3 Code webhook wakeups.**

**零 Token 消耗、跨平台（Windows / Linux / macOS）的本地实验盯梢器：只在实验异常、卡死或完工时，通过 T3 Code 官方 Webhook 自动唤醒远程 AI 执行器。**

---

## Why this exists / 为什么做这个工具

When an AI coding agent (Codex, Claude, Antigravity, etc. running inside **T3 Code**) launches a 2–8 hour training or evaluation job, keeping the agent turn open to poll logs every 5–15 minutes wastes large amounts of tokens and context window—especially in long threads.

`t3-exp-watchdog` separates **execution supervision** from **LLM reasoning**:

```text
AI Executor starts experiment via `t3-watchdog start ...`
        │
        ├─ Verifies JSON startup receipt (< 2s)
        └─ Ends turn immediately → 0 LLM tokens while waiting!
                │
                ▼
Local Python watchdog (0 tokens, stdlib-only, detached background process)
  • Watches process exit code (wrap mode) or external PID (attach mode, PID-reuse safe)
  • Watches log/output freshness (catches deadlocks / silent hangs)
  • Scans newly appended log lines for OOM / Traceback / NaN / custom regex
  • Watches sentinel receipt files (done / error globs)
  • Optional nvidia-smi GPU idle watchdog
                │
                ▼ (ONLY on failure, stall, or completion)
HMAC-SHA256 signed HTTP POST → T3 Code official Webhook (`schedule_task`)
  • Idempotent `X-Watchdog-Delivery` + `event_id`
  • Exponential backoff retries on transient network failure
  • Circuit breaker (`max_wakes`, default 3) + per-type cooldown (anti-spam)
  • Secret redaction on log tails & atomic secret-free state files
```

### Why not reuse existing Linux-only monitors?
Existing community tools (such as `Fr4nzz/t3-external-monitor`) rely on POSIX-only `fcntl`/`/proc` and undocumented internal T3 CLI/HTTP endpoints. `t3-exp-watchdog`:
- Runs natively on **Windows** (Win32 `ctypes` `OpenProcess`/`GetProcessTimes` with PID-reuse protection & `DETACHED_PROCESS`), **Linux**, and **macOS**;
- Has **zero third-party runtime dependencies** (pure Python 3.10+ standard library—safe in offline/air-gapped ML environments);
- Uses **T3 Code's official documented Webhook trigger** (`schedule_task` with `type: "webhook"`, HMAC-SHA256 verification, `replayKey`/`coalesceKey`, and `freshSession: true`).

---

## Installation / 安装

Requires **Python 3.10+** (standard library only, no external runtime dependencies).

```bash
pip install .
```

Or install directly from GitHub:

```bash
pip install git+https://github.com/Zhang-project/t3-exp-watchdog.git
```

For development and running tests (zero external test dependencies required):

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
# or with pytest:
pip install -e ".[dev]"
pytest
```

---

## Quick Start / 快速上手

### Step 1: Create a Webhook Task in T3 Code

In your remote project on T3 Code, create a scheduled task with `schedule.type = "webhook"` (see [`examples/t3_webhook_task.json`](examples/t3_webhook_task.json) or run `t3-watchdog print-t3-task`):

- Set `freshSession: true` so every wakeup starts with a clean, low-token context.
- Set HMAC signature verification (`header: "x-hub-signature-256"`, `encoding: "hex"`, `prefix: "sha256="`).
- Set `dedupe.replayKey = "{{headers.x-watchdog-delivery}}"` and `dedupe.coalesceKey = "{{body.run_id}}:{{body.event_type}}"`.
- Copy the returned `webhookUrl` (available via **T3 Connect**).

### Step 2: Save Credentials Locally (Never Commit Secrets!)

```bash
t3-watchdog init-webhook \
  --url "https://<your-t3-connect-webhook-url>" \
  --secret "<your-hmac-secret>"
```

Credentials are stored privately in `~/.t3-watchdog/credentials.json` (never written into monitor state files or git repos). You can also pass `T3_WATCHDOG_WEBHOOK_URL` and `T3_WATCHDOG_WEBHOOK_SECRET` via environment variables.

Verify connectivity and signature:

```bash
t3-watchdog test-webhook
```

### Step 3: Launch an Experiment Under the Watchdog

#### Mode A — Wrap Mode (recommended: captures exact exit code & log)

```bash
t3-watchdog start \
  --run-id exp-stage1a-seed42 \
  --log-file ./logs/train.log \
  --done-file ./outputs/DONE.json \
  --error-file "./outputs/*stop_receipt.json" \
  --stall-minutes 30 \
  --gpu-idle-minutes 20 \
  --max-wakes 3 \
  -- python train.py --epochs 100
```

`start` spawns a detached background monitor, waits up to 5s to confirm `"status": "watching"`, prints a compact JSON receipt, and exits immediately. The AI agent can now **end its turn cleanly (0 token wait)**.

#### Mode B — Attach Mode (monitor an already-running PID / pipeline)

```bash
t3-watchdog start \
  --run-id exp-cpu-eval \
  --pid 12345 \
  --log-file ./logs/eval.log \
  --watch-path ./outputs \
  --done-file ./outputs/eval_complete.json \
  --stall-minutes 45
```

#### Inspect or Stop a Watchdog

```bash
t3-watchdog status exp-stage1a-seed42
t3-watchdog stop exp-stage1a-seed42
```

> **Safety guarantee:** `stop` terminates **only** the watchdog process—it never kills your running experiment.

---

## Agent Skill Integration

This repository includes a reusable agent skill at [`skills/t3-exp-watchdog/SKILL.md`](skills/t3-exp-watchdog/SKILL.md). Copy or symlink `skills/t3-exp-watchdog` into your Codex / Claude / T3 agent skills directory so your remote executor automatically follows the **Launch → Verify Receipt → End Turn (0-Token Standby)** protocol for every long-running experiment.

---

## Safety & Anti-Spam Design

1. **Circuit Breaker (`--max-wakes`, default `3`)**: Prevents a crash/stall loop from waking an AI agent infinitely overnight.
2. **Per-Type Cooldown (`--cooldown-seconds`, default `1800`)**: Suppresses repeated non-terminal alerts (`stalled`, `error_pattern`, `gpu_idle`) while still allowing terminal `failed`/`completed` notifications.
3. **Startup Grace Period (`--stall-grace-minutes`, default `10`)**: Avoids false stall or GPU-idle alerts during dataset loading / model compilation.
4. **Secret Hygiene**: Credentials live outside project repos, never appear in state files, and log tails are automatically scrubbed for tokens, API keys, Bearer headers, and webhook URLs.
5. **Prompt-Injection Defense**: The recommended T3 webhook prompt template explicitly treats incoming webhook fields (`log_tail`, `reason`) as untrusted diagnostic hints and instructs the agent to verify actual workspace files before acting.

---

## License

MIT — see [LICENSE](LICENSE).
