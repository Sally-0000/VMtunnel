# VMtunnel

VMtunnel 让 WSL2 中的 Codex 通过 VMware 虚拟串口访问 Windows 分析虚拟机。来宾断开网卡后，仍能查询进程和事件日志、核对文件哈希、增量维护分析笔记，并运行受控的命令会话。无需给来宾分配 IP，也无需开启共享目录或安装 VMware Tools。

**版本 1.3.0** · [使用指南](docs/guide.md) · [验证记录](docs/verification.md) · [MIT 许可证](LICENSE)

> [!WARNING]
> 默认安装会注册登录任务，来宾助手和 System Informer 以 **SYSTEM** 身份运行。请只在获授权、可还原的专用虚拟机中使用。来宾安装镜像含私钥，不能作为公开附件分发。

## 数据如何流动

```mermaid
flowchart LR
    A["WSL2 · Codex CLI"] -->|MCP| B["Windows 宿主 · vmbridge"]
    B -->|VMware 虚拟串口| C["Windows 来宾 · vmguest"]
    B --> D["本地快照索引"]
    C --> E["笔记、进程与事件日志"]
    C --> F["System Informer"]
    C --> G["IDA 9（可选）"]
```

宿主桥与来宾助手通过 TLS 1.3 双向认证。每次处理一个请求，断线后不会自动重发。认证可以确认配对身份，来宾返回的文件、日志和命令输出仍应当作不可信数据处理。

## 可以做什么

| 分析任务 | 对应工具与限制 |
| --- | --- |
| 确认虚拟机状态 | `vm_status` 检查来宾连接。`vm_snapshot_list` 读取宿主上的快照索引，关机时也可用。 |
| 对照进程与日志 | 查询系统信息，保存进程快照，从新到旧读取 Application 和 System 事件。 |
| 维护分析材料 | 列出 `Notes` 顶层的笔记，在指定笔记中搜索或按行读取。修改时只替换唯一匹配的文本，结果另存为新文件。可核对 `Notes` 和 `Samples` 下文件的 SHA-256。 |
| 执行命令会话 | `exec_command` 使用提权令牌（`vmstart` 启动时即 SYSTEM），`exec_command_standard` 使用交互用户的受限、非提权令牌；`write_stdin` 写入输入或轮询新输出。`vm-exec` 和 `vm-exec-limited` 保留为一次性命令接口。 |
| 查询 System Informer | 通过动态目录查看当前可用的工具与资源，保留来宾端的连接和工具确认。 |
| 复核 IDA 数据库 | 可选的 IDAPython 接口在来宾内访问数据库，串口只传请求和有界结果。 |

详见 [20 个 MCP 工具的参数说明](docs/guide.md#mcp-工具)。处理不可信样本前，请先阅读[权限与隔离边界](docs/guide.md#安全与隔离)。禁止以 SYSTEM 或其他提升权限启动不可信样本。受限令牌仍可访问当前用户有权读写的文件。

## 1.3 更新

- 新增 `exec_command`、`exec_command_standard` 和 `write_stdin`，支持由来宾管理的持久 `cmd.exe` 会话、stdin 输入、增量输出读取和统一返回字段。
- 新增 `guest_list_dir`、`guest_search_files` 和 `guest_apply_patch`；`guest_read_file` 增加按行读取和行号分页。
- 来宾最多保留 32 个会话，每个会话的输出缓冲上限为 4 MiB，单次回复上限约为 80 KiB。运行中的会话连续 120 秒未收到写入或空轮询时，来宾会清理该会话。关闭宿主桥不会立即结束命令。
- 首次运行 `./codex-vm --vm` 会禁用 Codex 内置的宿主命令工具，再次运行可恢复原配置。开关只在启动时生效，直接运行 `./codex-vm` 会沿用上次的选择。VMtunnel MCP 保持加载。
- 保留 `vm-exec` 和 `vm-exec-limited` 作为一次性命令接口，默认 SYSTEM 与受限非提权令牌的边界保持不变。

## 从哪里开始

- **准备环境**　宿主需要 Windows x64、WSL2 和 VMware Workstation，来宾需要已登录的 Windows x64 交互会话。完整构建还依赖单独提供的 System Informer 组件。参阅[环境要求](docs/guide.md#环境要求)和[安装指南](docs/guide.md#安装)。
- **检查源码**　在 WSL2 的仓库根目录执行 `make test`。该目标运行 Go 竞态测试和 Linux、Windows 静态检查。Windows 原生测试和虚拟机验收范围见[验证记录](docs/verification.md)。
- **整理结果**　查看 [IDA 长任务指南](docs/ida-review.md)、[分析工作流](internal/mcp/analysis_guidance.md)和 [Markdown 报告模板](report/Malware-Analysis-Report-Template-v1.0.md)。
- **维护已有环境**　参阅[升级](docs/guide.md#从旧版升级)、[排错](docs/guide.md#常见问题排错)和[卸载](docs/guide.md#卸载)。

## 仓库与本地文件

仓库包含源码、测试、文档和空白报告模板。请将配对材料、部署镜像、真实样本、分析数据库和实际报告保留在本地。提交前检查暂存区，尤其注意 `build/pair/`、`dist/`、`cases/` 和 `reports/`。不要直接压缩整个工作目录上传。

本项目采用 [MIT 许可证](LICENSE)。System Informer、IDA 和其他第三方组件各自适用其原有许可。
