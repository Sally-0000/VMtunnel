# 更新日志

本项目的主要版本变更记录于此。

## [1.3.0] - 2026-12-25

### 新增

- 新增 `exec_command`、`exec_command_standard` 和 `write_stdin`，支持由来宾管理的持久 `cmd.exe` 会话、stdin 输入、增量输出读取和统一返回字段。`exec_command` 使用提权令牌（`vmstart` 启动时即 SYSTEM），`exec_command_standard` 使用交互用户的受限、非提权令牌。
- 新增 `guest_list_dir`、`guest_search_files` 和 `guest_apply_patch`；`guest_read_file` 增加按行读取和行号分页。
- 新增 `./codex-vm --vm`，可按项目切换 Codex 内置宿主命令工具；再次执行恢复，VMtunnel MCP 保持加载。

### 改进

- 来宾最多保留 32 个命令会话，每个会话输出缓冲上限为 4 MiB，单次回复上限约为 80 KiB。
- 运行中的命令会话连续 120 秒未收到写入或空轮询时，由来宾清理并终止进程树。
- 保留 `vm-exec` 和 `vm-exec-limited` 作为一次性命令接口，默认 SYSTEM 与受限非提权令牌的边界保持不变。
- 新增公开使用指南，并更新 20 个 MCP 工具、权限边界、升级步骤和验证记录。

## [1.2.0] - 2026-12-23

- 首次公开发布：双向 TLS 虚拟串口桥、来宾系统与诊断接口、System Informer 动态目录、受限令牌启动、IDAPython 和 `ida-review` 本地长任务入口。
