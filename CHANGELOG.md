# 更新日志（CHANGELOG）

本项目遵循语义化版本号（`MAJOR.MINOR.PATCH`）。

## v0.3.1 (2026-12-31)
**规则增强、防失忆最佳实践与 Webhook 模板补强**
- **启动前算力与显存自检规矩（`SKILL.md` / `README.md`）**：
  - 多卡默认分片真并行，杜绝空闲 GPU 长时间 0% 闲置；
  - 明确 **GPU-First** 原则：大特征矩阵、核矩阵、岭回归探针及 10k–20k bootstrap 优先向量化上 GPU（严禁单核 CPU Python 循环触发假死）；
  - 新增 **VRAM Hygiene（按需分层、算完即清）**：默认单层/微批流式计算并立即 `del` + `empty_cache()`，仅在明确需要同时使用多层激活时才保留多层，正式开跑前强制做最重路径峰值显存冒烟。
- **Webhook 模板与停机边界升级（`cli.py` `print-t3-task` / `examples/t3_webhook_task.json` / `SKILL.md`）**：
  - 新增 **【停机必报】** 条款：除明确过期/重复或已核验新 `run_id` 续跑外，凡停机、失败、熔断或等待授权状态必须回报根因与资源读数，杜绝静默下班；
  - 明确 **不误杀无关桌面/系统 GPU 进程**：验收 GPU 残留时只核查本实验进程树，严禁终止宿主机远程桌面（如 `awesun_desktop` / `Xorg`）等无关进程。
- **双线程协作 `freshSession` 防失忆指南（`SKILL.md` / `README.md`）**：
  - 补充在“顾问线程 + 执行线程”协作且开启 `freshSession: true` 时，由用户将固定顾问线程授权与数据/基线边界写入 `AGENTS.md`、同时精简跨线程合同的规范，防止会话刷新后只读不执行。

## v0.3.0 (2026-12-30)
**主机内存 / CPU / 线程防暴死守护与 Linux cgroup v2 硬围栏**
- 新增主机资源守护（`--resource-poll-seconds`、`--max-ram-percent`、`--min-ram-avail-gib`、`--kill-ram-percent`、`--kill-min-ram-avail-gib`、`--max-cpu-percent`、`--cpu-high-minutes`、`--kill-cpu-minutes`、`--max-threads`、`--kill-threads`），支持 `memory_high` / `cpu_high` / `threads_high` / `resource_guard_killed` 事件与 `system_readings` 实测回报；
- 新增 `--thread-limit`，自动向被包装实验注入 `OMP/OPENBLAS/MKL/NUMEXPR_NUM_THREADS` 线程硬顶；
- Linux 下新增实验子 `systemd` scope 内核级 cgroup v2 硬围栏（`--target-memory-high`、`--target-memory-max`、`--target-memory-swap-max`、`--target-cpu-quota`、`--target-tasks-max`，配合 `OOMPolicy=kill`），超限只杀实验树、绝不拖死整机与看门狗；
- 扩充至 24 项零外部依赖单元测试全部通过。

## v0.2.0 (2026-12-29)
**Linux `systemd` 会话隔离与外部意外终止兜底告警**
- Linux `start` 默认自动使用独立 `systemd-run --user --scope --collect --property=KillMode=process` 脱离 T3 Code / Codex / SSH 瞬态会话控制组（支持 `--isolation auto|systemd|none`），彻底解决回合结束约 2 分钟后后台进程被整组 `SIGTERM` 误杀的问题；
- 区分主动 `t3-watchdog stop` 与外部意外 `SIGTERM`，意外被杀时自动尽力发出 `watchdog_terminated` 告警而非静默退出。

## v0.1.0 (2026-12-28)
**首个跨平台零 Token 盯梢器发布**
- 纯 Python 3.10+ 标准库实现（0 第三方依赖），支持 Windows / Linux / macOS；
- 支持包装模式（Wrap）与挂载模式（PID 复用防护）、日志/目录卡死监测、增量报错正则扫描、完工/停机回执文件通配符监测、可选 `nvidia-smi` GPU 空转监测；
- 对接 T3 Code 官方 Webhook（HMAC-SHA256 签名、`replayKey`/`coalesceKey` 幂等去重、熔断器 `--max-wakes`、同类告警冷却、日志脱敏、密钥零落地）；
- 配套中文 README、工作原理架构图、`print-t3-task` 模板与 Agent `SKILL.md`。
