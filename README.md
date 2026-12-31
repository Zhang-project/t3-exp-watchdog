# t3-exp-watchdog

**当前版本：`v0.3.1`**（完整版本记录见 [`CHANGELOG.md`](CHANGELOG.md)）

**零 Token 消耗、跨平台（Windows / Linux / macOS）的本地实验盯梢器：只在实验崩溃、卡死或完工时，通过 T3 Code 官方 Webhook 自动唤醒远程 AI 执行器。**

![t3-watchdog 工作原理](docs/architecture.png)

---

## 为什么做这个工具？

用 **T3 Code**（搭配 Codex / Claude / Antigravity 等智能体）跑 2~8 小时的模型训练或评估时，如果让 AI 一直开着回合、每隔几分钟查一次日志，会产生两个大问题：
1. **白烧大量 Token**：长线程每唤醒巡检一次，都要重读历史上下文；
2. **容易失联**：网络波动或客户端重启会直接打断在线轮询。

`t3-exp-watchdog` 把**盯进度**和**AI 思考**彻底拆开：

```text
AI 执行器用 `t3-watchdog start ...` 启动实验
        │
        ├─ < 2 秒内确认 JSON 启动回执
        └─ 立刻结束当前回合 → 等待期间 0 Token 消耗！
                │
                ▼
本地 Python 后台盯梢器（纯标准库、0 第三方依赖、脱离终端独立运行）
  • 进程监测：包装模式捕获真实退出码；挂载模式带 PID 复用防护，跨平台支持 Windows/Linux
  • 假死监测：盯日志和输出目录更新，超过阈值无变化自动抓死锁/卡死
  • 报错扫描：增量扫描新增日志（OOM / Traceback / RuntimeError / NaN / 自定义正则），不爆内存
  • 资源防暴死（v0.3.0）：5 秒级监控主机内存/CPU/实验进程树线程数，超限提前熔断仅杀实验树；自动限制 OMP/BLAS/MKL 线程数；Linux 下支持独立子 cgroup v2 硬围栏（MemoryHigh/MemoryMax/CPUQuota/TasksMax）
  • 回执文件：支持停机回执 / 完工标记文件（支持通配符）
  • 可选显卡监测：调用 nvidia-smi 抓 GPU 长时间 0% 空转
                │
                ▼（仅在异常、卡死或完工时触发）
HMAC-SHA256 签名 POST → T3 Code 官方 Webhook（schedule_task）
  • 幂等投递号 `X-Watchdog-Delivery` + `event_id`（防重复触发）
  • 断网指数退避重试 + 状态落盘
  • 熔断器（默认单次实验最多唤醒 3 次）+ 同类告警冷却期（防死循环刷屏烧额度）
  • 日志自动脱敏 + 状态文件零密钥
```

### 相比 Linux 专用监控脚本的优势
- **原生支持 Windows 与 Linux cgroup 脱离**：Windows 下使用 Win32 `ctypes`（`OpenProcess` / `GetProcessTimes` + `DETACHED_PROCESS`）；Linux 下 `start` 默认自动检测并用 `systemd-run --user --scope --collect --property=KillMode=process` 脱离 T3 Code / Codex / SSH 的瞬态会话控制组（如 `t3code-codex-*.scope`），防止回合结束 2 分钟后后台进程被整组 `SIGTERM` 误杀，无 systemd 时自动回退 `setsid`；
- **异常外部终止兜底告警**：区分主动 `t3-watchdog stop` 与外部意外 `SIGTERM`（如控制组回收/抢占），外部意外终止时尽力发出 `watchdog_terminated` 告警而非静默退出；
- **零第三方运行时依赖**：纯 Python 3.10+ 标准库，离线/内网训练环境开箱即用；
- **走 T3 Code 官方通道**：直接对接 T3 Code 原生 `schedule_task`（`type: "webhook"`），支持 HMAC 签名校验、`replayKey`/`coalesceKey` 去重，以及 `freshSession: true`（每次唤醒用干净上下文，最大限度省 Token）。

---

## 安装

需要 **Python 3.10 及以上版本**（运行时无任何第三方依赖）。

直接从 GitHub 安装：

```bash
pip install git+https://github.com/Zhang-project/t3-exp-watchdog.git
```

或本地源码安装：

```bash
git clone https://github.com/Zhang-project/t3-exp-watchdog.git
cd t3-exp-watchdog
pip install .
```

运行测试（无需安装任何测试依赖）：

```bash
# Linux / macOS
PYTHONPATH=src python -m unittest discover -s tests -v

# Windows PowerShell
$env:PYTHONPATH="src"; python -m unittest discover -s tests -v
```

---

## 快速上手（3 步跑通）

### 第 1 步：在 T3 Code 远程项目里创建 Webhook 任务

在 T3 Code 里创建一个 `schedule.type = "webhook"` 的自动化任务（可直接参考 [`examples/t3_webhook_task.json`](examples/t3_webhook_task.json)，或运行 `t3-watchdog print-t3-task` 生成模板）：

- 建议开启 `freshSession: true`：每次唤醒都在同一个监控线程里以**全新干净上下文**启动，不拖几千条历史记录；
- 开启 HMAC 签名校验：`header: "x-hub-signature-256"`、`encoding: "hex"`、`prefix: "sha256="`；
- 开启去重防抖：`replayKey: "{{headers.x-watchdog-delivery}}"`、`coalesceKey: "{{body.run_id}}:{{body.event_type}}"`；
- 创建完成后复制返回的 `webhookUrl`（需在 T3 Code 中启用 **T3 Connect**）。

### 第 2 步：在跑实验的机器上本地保存凭据（切勿提交进 Git！）

```bash
t3-watchdog init-webhook \
  --url "https://<你的-T3-Connect-Webhook-URL>" \
  --secret "<你的-HMAC-签名密钥>"
```

凭据会保存在本机私有路径 `~/.t3-watchdog/credentials.json` 中，绝不会写入实验状态文件或代码仓库。也可以通过环境变量 `T3_WATCHDOG_WEBHOOK_URL` 和 `T3_WATCHDOG_WEBHOOK_SECRET` 传入。

发送一条自检测试确认链路和签名正常：

```bash
t3-watchdog test-webhook
```

### 第 3 步：用盯梢器启动实验，然后让 AI 下班

#### 方式 A：包装模式（推荐，能拿到真实退出码和完整日志）

```bash
t3-watchdog start \
  --run-id exp-seed42 \
  --log-file ./logs/train.log \
  --watch-path ./outputs \
  --done-file ./outputs/DONE.json \
  --error-file "./outputs/*stop_receipt.json" \
  --stall-minutes 30 \
  --gpu-idle-minutes 20 \
  --max-wakes 3 \
  -- python -u train.py --epochs 100
```

`start` 会把盯梢器和实验放到后台独立运行，在 5 秒内确认状态变为 `"watching"` 并打印简短的 JSON 回执后立刻返回。AI 执行器此时直接结束本轮对话即可（**等待期间 0 Token 消耗**）。

#### 方式 B：挂载模式（盯一个已经在跑的进程 PID 或目录）

```bash
t3-watchdog start \
  --run-id exp-cpu-eval \
  --pid 12345 \
  --log-file ./logs/eval.log \
  --watch-path ./outputs \
  --done-file ./outputs/eval_complete.json \
  --stall-minutes 45
```

#### 查看状态 / 停止盯梢器

```bash
# 查看盯梢器与目标进程实时存活状态
t3-watchdog status exp-seed42

# 仅停止盯梢器，不会杀掉正在跑的实验进程
t3-watchdog stop exp-seed42
```

> **安全保证**：`stop` 只终止盯梢器本身，**绝不会**中断你正在运行的训练/评估任务。

---

## 常用参数速查

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--run-id` | 自动生成 | 本次实验的唯一标识 |
| `--log-file` | 无 | 日志文件路径（包装模式自动重定向 stdout+stderr；所有模式均增量扫描） |
| `--watch-path` | 无 | 额外监测的文件或目录（更新即视为有进度，防误判卡死，可重复传入） |
| `--done-file` | 无 | 完工标记文件或通配符（可重复传入） |
| `--error-file` | 无 | 停机/异常回执文件或通配符（可重复传入，出现即立刻唤醒） |
| `--poll-seconds` | `30` | 轮询间隔（秒） |
| `--stall-minutes` | `30` | 日志/目录超过多少分钟无变化判定为卡死（设 `0` 关闭） |
| `--stall-grace-minutes` | `10` | 启动宽限期（分钟），避免数据加载/编译阶段误报卡死或显卡空转 |
| `--gpu-idle-minutes` | 关闭 | 可选：所有被监控 GPU 连续空转多少分钟触发 `gpu_idle`（纯 CPU 阶段请勿开启） |
| `--resource-poll-seconds` | `5`（启用时） | 主机内存 / CPU / 线程守护的快速轮询间隔（秒） |
| `--max-ram-percent` / `--min-ram-avail-gib` | 关闭 | 主机内存使用率上限 / 可用内存下限告警（触发 `memory_high`） |
| `--kill-ram-percent` / `--kill-min-ram-avail-gib` | 关闭 | **防暴死硬熔断**：内存越界持续 `--kill-sustain-seconds`（默认 5 秒）后提前终止被包装实验树并上报 `resource_guard_killed` |
| `--max-cpu-percent` / `--cpu-high-minutes` | 关闭 / `5` | 主机 CPU 持续高占用告警（触发 `cpu_high`），可选配 `--kill-cpu-minutes` 熔断 |
| `--max-threads` / `--kill-threads` | 关闭 | 实验进程树总线程数告警 / 熔断（防爆线程，触发 `threads_high` / `resource_guard_killed`） |
| `--thread-limit` | 关闭 | 自动为被包装实验注入 `OMP/OPENBLAS/MKL/NUMEXPR_NUM_THREADS` 线程上限 |
| `--target-memory-high` / `--target-memory-max` / `--target-memory-swap-max` | 关闭 | **Linux 内核级 cgroup v2 内存硬围栏**（作用于独立实验子 scope，超限只杀实验、绝不拖死整机和看门狗） |
| `--target-cpu-quota` / `--target-tasks-max` | 关闭 | **Linux 内核级 CPU 配额与最大任务/线程数硬顶**（如 `1400%` 预留系统核、`256` 防占满线程） |
| `--max-wakes` | `3` | **熔断上限**：单次实验最多允许唤醒 AI 的次数 |
| `--cooldown-seconds` | `1800` | 同类非终态告警（卡死/日志报错/GPU 空转）的冷却间隔（秒） |
| `--isolation` | `auto` | 后台隔离策略：`auto`（Linux 优先用独立 `systemd-run --user --scope` 脱离会话 cgroup，不可用时回退 `setsid`）、`systemd`（强制要求）、`none`（仅 `setsid`） |
| `--no-wake-on-success` | 关 | 加上后正常完工保持静默，只在出问题时唤醒 |
| `--stop-on-alert` | 关 | 加上后首次异常告警发出即停止盯梢 |

---

## 配套 Agent Skill（给 AI 执行器直接用）

仓库自带开箱即用的智能体技能文档：[`skills/t3-exp-watchdog/SKILL.md`](skills/t3-exp-watchdog/SKILL.md)。
把 `skills/t3-exp-watchdog` 复制或软链到 Codex / Claude / T3 的技能目录后，远程执行器每次跑长实验都会自动遵守：
- **启动前算力与显存自检**：多卡默认分片并行、大矩阵/探针与 10k–20k bootstrap 优先向量化上 GPU 计算（GPU-First，防拖垮主机内存与单核假死）、默认逐层/流式算完即 `del` + `empty_cache()`（非明确需求绝不默认同时囤积多层激活爆显存），以及最重路径峰值显存冒烟；
- **停机必报、不误杀无关桌面进程与 `freshSession` 双线程防失忆**：异常停机一律回报根因与资源读数，验 GPU 残留只查实验进程树，双线程协作时把固定顾问授权边界写入 `AGENTS.md` 防止新会话失忆；
- **「套壳启动 → 核验回执 → 立刻下班待机」** 规矩，不再原地空等烧额度。

---

## 安全与防烧额度机制

1. **熔断保护（`--max-wakes`，默认 3 次）**：即使脚本半夜死循环报错，也不会无限次唤醒 AI 烧干额度。
2. **同类冷却期（`--cooldown-seconds`，默认 30 分钟）**：卡死、日志报错等非终态告警不会刷屏；但进程真正崩溃退出或正常完工时仍会准确通知。
3. **密钥零落地**：Webhook URL 和 HMAC 密钥只读环境变量或 `~/.t3-watchdog/credentials.json`，绝不写入状态 JSON；上报前的日志尾部会自动脱敏常见 Token、Bearer、API Key 和 Webhook URL。
4. **防提示词注入**：推荐的 T3 Webhook 唤醒模板明确要求 AI 将 `{{body.log_tail}}` 等外部字段视为**不可信诊断线索**，必须独立核查工作区本地文件后再做处理。

---

## 开源协议

MIT License — 详见 [LICENSE](LICENSE)。
