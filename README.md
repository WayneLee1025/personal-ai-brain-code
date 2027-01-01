# Personal AI Brain Gateway

在本机为 Markdown 记忆提供分级访问和任务授权的 MCP 网关。此代码候选使用 Python 3.11 或更高版本和标准库。MCP 通过 STDIO 调用，日常 Codex 入口使用 `codex_readonly`，只提供 `memory_get`、`memory_search`、`memory_context`。

## 本地试跑

下列命令在相邻目录生成演示数据，然后启动只读网关。`--root` 指向生成的目录。MCP 客户端使用相同的启动命令和参数。

```text
python -B examples/bootstrap_demo.py --root ../brain-demo
python -B gateway/src/mcp_server.py --root ../brain-demo --caller codex_readonly
```

升级现有 MCP 客户端时，请先检查启动参数。缺少 `--root` 或传入空白值时，服务会在初始化前退出。请将它指向仓库外的运行目录。

省略 `--caller` 时，STDIO 服务和 Python 适配器均使用 `codex_readonly`。若原配置依赖 `memory_review`，经授权后显式传入 `--caller codex`。提交建议还需 `--allow-propose`。单独传入该开关不会扩大只读身份的权限。以上说明适用于随附策略，管理 CLI 的默认值保持原样。

在独立终端运行回归。

```text
python -I -B tests/test_release.py -v
```

## 数据根目录与策略

运行目录包含 `brain/`、`gateway/config/access_policy.json` 和 `gateway/schemas/`。网关将审计和任务授权状态保存在该目录的 `audit/`。Markdown 记忆用 frontmatter 的 `sensitivity` 声明 L0、L1 或 L2。需要保护独立段落时使用 `<!-- sensitivity: L2 -->` 与 `<!-- /sensitivity -->`。

策略模板的 `read_projection.restricted_fact_ids` 可列出旧式 `facts.md` 表格中需要隐藏的条目标识。默认为空。 `read_projection.finance_review_document` 指向 `private/` 下的财务复核文档，默认值为 `private/finance-review.md`。保留对具体任务、文件和调用身份的授权校验。

本地管理入口为 `python -B gateway/src/cli.py --help`。治理检查识别 `[metric:demo_interval] 5ms` 形式的数值条目，并报告同一指标的冲突。
