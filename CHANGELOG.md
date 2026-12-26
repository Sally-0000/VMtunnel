# 更新日志

本项目的主要版本变更记录于此。

## [1.4.0] - 2026-12-26

### 安全与安装

- 来宾组件固定安装到 `%ProgramFiles%\VMtunnel`，安装根目录、程序、System Informer、`guest.json` 和 `ida.json` 仅管理员与 SYSTEM 可写；安装账户的普通令牌只能查看根目录，不能读取配对私钥。
- `Notes`、`Samples` 和 `IdaReviews` 使用独立 ACL，允许安装账户的普通令牌读写分析数据。IDAPython 临时工作目录移至安装根目录的 `.idapython-*`，与可写分析数据隔离并在任务结束后清理。
- 新增 `Install.ps1`，由 `Install.cmd` / `Update.cmd` 调用；通过临时目录复制后移动安装，拒绝已存在的目标目录、旧进程、旧登录任务和旧自启项，不导入旧目录中的程序、密钥或配置。
- 1.3 及更早的 `%LOCALAPPDATA%\VMtunnel` 不再自动合并，旧版分析数据需核对后以普通账户手动恢复；`Update.cmd` 不再自动启动安装后的服务。
- `vmstart.exe` 仅允许从 `%ProgramFiles%\VMtunnel` 启动；`ida-review.exe` 也从该安装目录检查 `Notes`。

### 改进

- 增加安装策略脚本测试和打包校验，ISO 现在包含 `Install.ps1`。
- 更新 README、使用指南、验证记录和 IDA 文档中的安装路径、升级步骤与权限说明。
- 保留 1.3 的 20 个 MCP 工具、双令牌命令入口、笔记工具、System Informer 动态目录和 IDAPython 功能不变。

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
