# VMtunnel 构建与验证

## 本机验证记录

维护者已反馈 1.3.0 在其环境中可用。1.4.0 安装目录安全更新已合并，下表涉及 1.4 的项目仍以本机专项测试为准，标为「待真机验证」的项目缺少真实来宾记录。

| 项目 | 覆盖范围 | 结果 |
| --- | --- | --- |
| 配对和传输 | 连续事务、残留串口字节、最大帧、错误配对、截断包和长度越界 | 通过 |
| 来宾文件处理 | UTF-8、禁止覆盖、路径穿越、设备名、错误扩展名、非法 JSON 和大小上限 | 通过 |
| 1.3 笔记工具 | `guest_list_dir`、`guest_search_files`、`guest_read_file` 按行读取和 `guest_apply_patch` 的排序、分页、中文与超长行、重复匹配拒绝、禁止覆盖、JSON 校验以及与旧版字节分页兼容 | 通过（Windows/Linux 单元测试） |
| MCP | 初始化、通知、列工具、参数检查、拒绝未声明的操作 | 通过 |
| MCP 分析提示词 | `initialize` 响应的 `instructions` 追加合并的 v2.1 分析提示词；测试核对各模块关键内容及原有安全限制仍保留 | 通过 |
| Windows 实际命名管道 | 用本机管道服务器代替 VMware。经宿主桥、TLS、来宾处理器，写入并读回中文文本，拒绝同名覆盖。使用临时目录和临时配对 | 通过 |
| 文件哈希、快照读回 | Windows 和 Linux 下测试带中文子目录的 500000 字节二进制文件、禁止越界、800 行模拟快照、跨 UTF-8 边界分段和整文件哈希 | 通过 |
| Windows 诊断 | 在本机管道测试中调用真实 Windows API，校验系统版本、内存、测试进程 PID、临时进程快照 SHA-256、Application 和 System 日志过滤。未将实际进程名或日志正文写入测试输出 | 通过 |
| 真实来宾读写（1.2.0 历史记录） | 使用 1.2.0 完整包经串口创建含中文和 emoji 的新笔记，读回内容、字节数和 SHA-256 一致；`guest_file_hash` 一致；同名覆盖被拒绝 | 通过 |
| `vm-exec` 执行 | MCP 工具名保持 `vm-exec`（Codex 模型侧显示为 `vm_exec`，批准配置仍按原始名 `vm-exec` 匹配）；Windows 本机调用 `cmd.exe` 校验引号与 `&`/重定向解析、stdout/stderr、退出码、超时结束进程树、输出裁剪和 UTF-8 边界、`ShellExecuteExW` 进程句柄、两条单向命名管道的请求/响应、无效请求拒绝、管道超时和严格参数校验 | 通过 |
| 来宾 `vm-exec` UAC（旧普通模式） | 目标来宾 1.2.0 普通会话弹出 UAC；确认后 `whoami /groups` 为 `High Mandatory Level`，返回 `exit_code=7` 和正确的 stdout/stderr；1 秒超时终止 `ping`，随后 SI 查询无残留进程，串口会话继续可用 | 通过 |
| SYSTEM 启动器构建 | Windows/amd64 交叉编译 `vmstart.exe`，Linux/Windows `go vet`，ISO 解包校验；代码覆盖 UAC 提权、`VMtunnel` 登录任务、`lsass.exe` token 复用与回退、`TokenSessionId` 切换、重复实例清理及 SI/vmguest 隐藏启动 | 编译、静态检查和 ISO 打包校验通过 |
| 来宾 SYSTEM 自动启动 | 批准一次 UAC 后核对 SI 与 `vmguest.exe` 的用户为 `NT AUTHORITY\SYSTEM`、SessionId 为当前交互会话，`VMtunnel` 计划任务存在，`vm-exec` 不再弹 UAC | 待真机验证（检查时目标虚机未运行） |
| 受限令牌启动 | `internal/guest/limited_windows_test.go` 在 Windows 本机验证完整性标签、结果裁剪和请求校验；验证非提升进程默认使用当前令牌，并通过 `CreateRestrictedToken` 禁用 Administrators SID、降到 Medium 完整性后由 `CreateProcessAsUser` 启动 `cmd.exe`，核对输出、退出码和 Medium/Low 完整性 SID。Agent/MCP 测试覆盖分派、参数限制和恶意样本禁止 SYSTEM 启动的提示 | 通过（Windows 本机）；SYSTEM 转入交互用户令牌待真机验证 |
| 1.3 会话命令 | `exec_command`、`exec_command_standard`、`write_stdin` 的 MCP 参数校验、分派和返回预算；Windows 主机实际启动 `cmd.exe` 验证标准令牌会话、`yield_time_ms` 先返回 `session_id`、`write_stdin` 轮询续读、最终退出码和 `session_id` 清理；还覆盖 UTF-8 与 GBK 双字节分片、32 会话上限、4 MiB 输出缓冲截断、Job Object 清理和桥接配置中的询问项 | 通过（Windows 主机）；真实来宾 SYSTEM/交互令牌待验证 |
| IDAPython 配置与执行 | `internal/idapython` 单元测试覆盖 `python311\python.exe`/`idat.exe` 解析、`ida.json` 往返与未知字段、`idalib`/`idat` 配置校验、数据库任务号/相对路径、目录穿越、UNC、符号链接和空文件拒绝、代码校验、结果裁剪、执行器串行/超时/工作目录清理；Windows 测试运行校验 `OPENFILENAME` 布局和过滤器；MCP 目录和参数校验覆盖 `ida_python` | 单元测试、Linux/Windows vet 和 Windows 测试运行通过；真实 IDA 许可与执行待真机验证 |
| 真实 VMware 快照索引 | 在目标虚拟机关机时，通过发布版 MCP 读取 VMware 生成的快照索引，验证 GBK 编码、条目读取和当前 UID 分页；来宾离线后再次查询成功 | 通过 |
| SI 代理 | VS 2022 Release x64 编译同源 simcp。经管道和来宾处理器调用代理，在 SI 关闭时返回 `running=false` | 通过 |
| SI 动态目录与调用 | `internal/guest/broker_test.go` 覆盖 `tools`/`resources`/`prompts` 目录查询、分页、搜索、单项完整 schema、资源名称/URI 解析、SI 结构化错误透传、拒绝跨 kind 参数和超大响应替换为 `result_too_large`；`internal/guest/guest_test.go` 和 `internal/mcp/server_test.go` 覆盖 `si_catalog`/`si_call` 参数、分派、工具注解及初始化提示词中的样本启动限制；真实 `simcp` 在 SI 关闭时验证 `si_status` | 通过（单元与 SI 关闭场景）；真实 SI 的目录与全部工具调用待真机验证 |
| 安装盘 | 读取 v4 AgentTools 内的 119 个工具定义并全部启用，保留连接确认和每工具默认确认策略（不写入 `Confirm`）。ISO 解包后再次校验 119 个 `Access` 均为 `"1"`、`KsiEnable=0`、`AgentTools.Enabled=1`、`ConfirmConnections=1`、`AllowSandboxedClients=0`；并校验 EXE、来宾身份、对端证书及宿主私钥未进入 ISO | 通过 |
| 1.4 安装与迁移 | Windows PowerShell 语法、替代身份下的临时目录继承验证。正式部署还需验证目录所有者、受限令牌访问、旧任务拦截与数据恢复 | 临时目录验证通过，管理员安装待实机验收 |
| Codex CLI 0.171.0 | 临时配置安装真实本地插件，另测单会话启动器。两个入口都公开 20 个工具（含 `exec_command`、`exec_command_standard`、`write_stdin`、`guest_apply_patch`、`si_catalog`、`si_call`、`vm_exec_limited`）；`vm_status` 响应可正确解析（探针来宾离线时，执行需要来宾的操作前需启动来宾） | 通过 |
| 真实 Workstation 串口和来宾 SI（上一轮构建） | 上一轮 1.2.0 完整包通过命名管道串口连通，`vm_status`、系统信息、事件日志、SI 状态和 SI 进程查询均通过；`vm_snapshot_list` 可通过分页读取快照。后续版本已合入会话命令、笔记工具、动态目录和安装目录安全更新，真实来宾验收范围见下文 | 1.2.0 通过，后续版本的逐项记录待补充 |

## 数据来源和限制

- 宿主机上 `vmrun listSnapshots` 对这台 VM 提示需要密码。本项目直接读同目录下现有的快照索引，不读取或修改 VMX 加密字段，也不创建、还原或删除快照。仅当授权的宿主账户能读取该文件时才可用。字段说明见 [Broadcom 快照索引示例](https://knowledge.broadcom.com/external/article/405520/delete-snapshot-task-fails-with-error-a.html)。
- 来宾查询使用 Windows 事件日志 API，按记录从新到旧读取。只处理本地 Application 和 System 通道，使用数值筛选项，关闭每个事件句柄。详见微软的 [EvtQuery](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery)、[EvtNext](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtnext) 和 [EvtRender](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtrender) 文档。
- 通过 Windows 测试表示对应代码已在宿主 Windows 临时测试环境运行。目标来宾已在 1.2.0 旧完整包下实机确认串口、SI、读写和普通管理员执行；后续版本的持久命令会话、笔记工具、动态 SI 目录、受限令牌与 SYSTEM 自动启动已在本机完成构建和测试，1.4 的 Program Files 安装、ACL 与启动路径约束已通过语法和策略单元测试，管理员安装与真实来宾路径仍待按“真机验收”复核。未将实际进程名、事件正文、密钥、用户组明细或主机标识写入仓库。
- `vm-exec` 的父进程为每次调用创建两条独立的单向命名管道：请求管道为 `PIPE_ACCESS_OUTBOUND`（父进程写、助手读），响应管道为 `PIPE_ACCESS_INBOUND`（助手写、父进程读），并设置 `PIPE_REJECT_REMOTE_CLIENTS` 和 `FILE_FLAG_FIRST_PIPE_INSTANCE`；不使用 `PIPE_ACCESS_DUPLEX` 或 `Runs` 临时文件。`vmguest.exe` 已是 SYSTEM 或提权管理员时直接启动 `-elevated-run` 助手，否则使用 `ShellExecuteExW` 的 `runas` 动词拉起助手；双方通过 4 字节长度帧传输有界 JSON，助手在执行命令前先连接响应管道以确认父进程仍在等待，再运行 `cmd.exe /D /S /C` 并写回有界结果。Windows 本机测试验证了命令解析、超时终止、输出编码/裁剪、`ShellExecuteExW` 进程句柄、单向管道往返、无效请求拒绝和管道超时；真实来宾会话中已验证旧普通模式的 UAC 确认、High Mandatory Level、stdout/stderr、退出码以及超时后无残留进程（旧文件队列实现在目标 VM 上验证，新管道实现待真机复核）。
- `vm-exec-limited` 复用 `vm-exec` 的单行命令、超时和输出裁剪规则，但始终以交互用户的受限、非提权令牌启动 `cmd.exe`。当前 `vmguest` 已是普通、非提升且完整性不高于 Medium 的用户令牌时直接使用当前令牌；`vmguest` 为 SYSTEM 时启用 `SeTcbPrivilege`，调用 `WTSQueryUserToken` 获取当前交互会话的用户令牌（失败时回退到同会话的 `explorer.exe`），优先使用 `GetLinkedToken` 的 UAC 过滤令牌，否则用 `CreateRestrictedToken` 创建禁用 Administrators SID 的受限令牌，并在需要时通过 `SeRelabelPrivilege` 降到 Medium 完整性。实现拒绝 SYSTEM、LOCAL SERVICE、NETWORK SERVICE 和 `S-1-5-80-*` 服务令牌，也拒绝仍为提升状态或高于 Medium 的令牌。命令使用用户环境块和用户目录、`NUL` stdin、独立 stdout/stderr 管道、隐藏窗口和 Job Object；返回 `privilege=limited`、`elevated=false`、实测完整性、用户信息、`token_source`、退出码和有界输出。`exec_command_standard` 复用同一受限令牌路径，但保持 stdin 打开并返回持久会话。Windows 本机测试验证了受限令牌创建和 `CreateProcessAsUser` 启动路径；SYSTEM 转入交互用户令牌的实机路径待真机验证。该功能只降低权限，不是同用户文件隔离边界；恶意或不可信样本只能通过 `exec_command_standard` 或 `vm-exec-limited` 启动，禁止用 `exec_command`、`vm-exec`、`ida_python` 或特权 System Informer 操作以 SYSTEM/提权权限启动。
- `exec_command`、`exec_command_standard` 和 `write_stdin` 共享会话管理器：`exec_command` 直接使用 `vmguest` 当前提权令牌并要求 `vmguest` 已是 SYSTEM/提权状态，不自行触发 UAC；`exec_command_standard` 直接复用 `acquireLimitedToken()`，失败时不会回退 SYSTEM。命令通过 `CreateProcess`/`CreateProcessAsUser` 以隐藏窗口、独立 stdin/stdout/stderr 管道和 `CREATE_UNICODE_ENVIRONMENT` 启动，stdout/stderr 合并解码；每个进程树由 kill-on-close Job Object 管理，均由来宾清理空闲 120 秒的运行会话。`yield_time_ms` 到期仍在运行时返回 `session_id`，`write_stdin` 写入输入或轮询新输出；最多 32 个运行会话，每会话缓冲 4 MiB，单次回复约 80 KiB，按 UTF-8 边界裁剪。已结束会话在缓冲排空后立即删除，未排空者从完成起最多保留 10 分钟。输出优先按 UTF-8 解码，否则按当前 OEM 代码页处理；DBCS 按完整字节对扫描，避免把合法尾字节误判成待续前导字节。统一返回 `output`、`wall_time_seconds`、`exit_code`、`running`、`truncated`、`next_offset`、`privilege`、`elevated`、`user`、`user_sid`、`integrity`、`token_source` 和可选 `failure`；会话由来宾管理，桥接进程退出不会立即清理。Windows 主机测试验证了标准令牌真实命令、会话续读、分派和参数校验；真实来宾 SYSTEM 会话及交互用户令牌仍待真机验证。
- `vmstart.exe` 由 `Start.cmd` 调用。首次提权运行会注册 `VMtunnel` 登录任务（`HighestAvailable`），启用 `SeDebugPrivilege` 后复用 `lsass.exe` 的 token（失败时依次回退 `winlogon.exe`（当前会话）、`services.exe`、`wininit.exe`），先启动内部 SYSTEM 阶段，再把复制出的 SYSTEM token 的 `TokenSessionId` 切换到当前交互会话，以同一 SYSTEM + 会话身份启动 System Informer 和 `vmguest.exe`。AgentTools 要求客户端 `simcp.exe` 与 SI 的用户 SID 和 SessionId 一致，因此不能直接使用仍处于 Session 0 的 lsass token；若登录任务创建失败，启动器回退写 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VMtunnel`。日志位于安装目录的 `vmstart.log`。
- System Informer 通过固定 MCP 工具 `si_status`、`si_catalog`、`si_call` 动态接入，不把 AgentTools 平铺成数百个 MCP 工具。便携副本从 `AgentTools.dll` 读取工具 schema，将全部 119 个 `AgentTools.Tools.<name>.Access` 设为 `"1"`，不写入 `Confirm` 项，因此连接确认和工具级默认确认保持原样。`si_catalog` 通过 `tools/list`、`resources/list`、`prompts/list` 获取实时目录，支持 `query`、`offset`/`limit` 分页，传入 `item` 返回完整 schema；`si_call` 通过 `tools/call`、`resources/read`、`prompts/get` 调用任意已发现项，并原样透传 SI 的结构化错误和提示字段（如 `needs_elevation`、`needs_driver`、`consent_required`、`retryable`）。串口单帧上限为 104 KiB，超限结果替换为 `is_error=true` 的 `result_too_large`，需按 schema 缩小 limit 或字节范围。MCP 初始化提示词和工具描述写死恶意或不可信样本只能通过 `exec_command_standard` 或 `vm-exec-limited` 启动，不能用 `exec_command`、`vm-exec`、`ida_python` 或特权 SI 操作以 SYSTEM/提权权限启动。
- MCP 初始化 `instructions` 在原有环境与安全约束后附加 `internal/mcp/analysis_guidance.md`（v2.1 合并提示词），覆盖分析流程、静态分析、保护层与多映像研判、动态行为观测、证据账本与分析状态、网络行为与 IOC 提取和逆向分析报告；报告章节已内化 `report/Malware-Analysis-Report-Template-v1.0.md` 的完整 Markdown 模板，并强制按模板输出。不替换或放宽样本只能通过 `exec_command_standard` 或 `vm-exec-limited` 启动的限制。
- `Start.cmd` 在 `%ProgramFiles%\VMtunnel\ida.json` 不存在时调用 `vmstart.exe --configure-ida`，通过 `comdlg32.dll` 的 `GetOpenFileNameW` 弹出文件选择框（不改变工作目录），保存所选 `python311\python.exe` 或 `idat.exe` 的绝对路径、模式和 IDA 目录。取消选择返回成功并继续启动 VMtunnel，配置失败会显示错误框并记录到 `vmstart.log`。`vmstart.exe` 仅允许从 `%ProgramFiles%\VMtunnel` 启动，`ida-review.exe` 也从该安装目录检查 `Notes`。`ida_python` 只接受已有本地 `.i64`/`.idb`，拒绝任务号以外的非法格式、目录穿越、UNC/设备路径、符号链接和空文件；`idalib` 模式用 `IDADIR` 和隔离工作目录调用所选 Python，`idat` 模式以 `-A -L... -S...` 执行嵌入的固定 runner。每个任务在安装根目录的 `.idapython-*` 临时目录中写入 request/result JSON，串行执行，超时通过 Windows Job Object 终止进程树；不保存时分别调用 `close_database(False)` 或设置 `ABANDON_DATABASE=YES`。由于默认以 SYSTEM 运行，真实许可必须对 SYSTEM 可用（IDA 安装目录中的 `ida.hexlic` 或 `IDA_LICENSE`），当前尚未在目标来宾上验证许可和真实 IDA 执行。

## 构建

WSL2 内运行。宿主有 Windows 互操作、Go 1.26.10 工具链、Python 3、GNU Make、7z 和 VMware Workstation。构建路径通过环境变量提供，示例中的路径需按本机安装位置调整。

| 变量 | 用途 |
| --- | --- |
| `SI_SRC` | System Informer 工作树，含 `release/SystemInformer-zhCN-v4-x64.zip` |
| `SI_DEPS` | 复用 `packages` 和 `include` 的依赖目录 |
| `VMWARE` | VMware Workstation 安装目录，含 `mkisofs.exe` 和 `vmrun.exe` |
| `VMTUNNEL_VMX` | 可选，默认 VMware `.vmx` 路径 |
| `VCVARS64` | Visual Studio x64 开发环境脚本的 Windows 路径，例如 `C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat` |
| `MSBUILD` | MSBuild.exe 的 Windows 路径，例如 `C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\amd64\MSBuild.exe` |
| `WINDOWS_SDK_VERSION` | 可选，Windows SDK 版本，默认 `10.0.28000.0` |
| `VMT_BUILD_ROOT` | 构建 simcp 时使用的 Windows 可见临时目录，例如 `/mnt/c/Users/Public` |

```bash
make package
make test
make test-windows
make test-broker
make test-codex
(cd dist && sha256sum -c SHA256SUMS)
```

- `make package` 编译宿主、来宾与 `vmstart.exe`，并把 `Install.cmd`、`Install.ps1`、`Update.cmd`、`Guest\vmstart.exe`、`Guest\Start.cmd` 等写入 ISO 后解包校验。校验包括全部 119 个 `AgentTools.Tools.<name>.Access` 为 `"1"`、AgentTools 基础开关符合预期、配对文件与编译产物一致；1.4 从可信介质重新安装，不合并旧设置。仅首次生成配对，已有配对将复用。编译 simcp 的脚本在单独的临时目录工作，项目依赖通过临时目录联接引用。如变更了 SI 源码，运行 `scripts/build-simcp.sh` 后再次打包。Windows 上可运行 `powershell -ExecutionPolicy Bypass -File scripts/test-install-policy.ps1`，只检查 ACL 策略构造，不执行提权安装。
- `make test` 包含竞态检测、Linux 与 Windows 的 vet。`test-windows` 会在宿主上运行本地命名管道测试、笔记列表/搜索/按行读取/增量修改测试、`vm-exec` 与 `vm-exec-limited` 一次性命令测试、`exec_command`/`exec_command_standard`/`write_stdin` 会话与续读测试（含受限令牌创建和 `CreateProcessAsUser` 路径）以及 `idapython` 配置/对话框布局测试，既不打开实际 VM 管道、不启动 SI、不启动 IDA，也不触发 UAC。`test-broker` 还会运行真实 simcp，适用于宿主没有运行 System Informer 时。
- `go test ./internal/idapython` 使用临时假 IDA 目录和 Linux 假执行器验证配置、数据库边界、请求/结果协议、超时和临时目录清理；`make test-windows` 中的 Windows 测试额外验证 `OPENFILENAME` 结构大小和对话框过滤器。这些测试不打开文件选择框，也不验证真实 IDA 许可、`idalib` 或 `idat` 的实际数据库读写。
- `test-codex` 使用临时 Codex 目录和宿主回环上的模拟模型服务。测试只调用 `vm_status`，并校验本地插件和单会话启动器都公开 20 个工具。生产桥和来宾不会启动 HTTP 服务。测试时不要有其他客户端占用虚拟机管道。
- 没有把原 SI 工作树的未提交更改纳入本项目。若更换发布包版本，需重新核对 AgentTools 的工具定义、签名要求和命令行协议。

## IDA 与 IDAPython 的离线检查

`go test -race ./internal/idareview` 使用合成文件和模拟时钟。第 75 秒通过现有 `guest_read_file` 读回同一任务的早期摘要，第 140 秒才确认最终状态。还覆盖缺失数据库、缺失结束标记、异常退出、同名保护、非 PE 输入、数据库摘要、长摘要裁剪、并发登记、最近 20 项索引，以及 `--cleanup` 的保留/删除边界和无效索引保护。这些检查未启动 IDA 或连接虚拟机。使用范围见 [IDA 长任务](ida-review.md)。

`go test -race ./internal/idapython` 覆盖配置解析、`ida.json` 校验、数据库路径边界、代码校验、结果裁剪和假执行器的超时/清理。`make test-windows` 会在 Windows 上编译并运行 `internal/idapython` 测试，验证对话框结构和过滤器，但不打开文件选择框。真实 IDA 的许可、`idalib` 模块加载、`idat` 批处理脚本和数据库落盘仍需在来宾中确认。

## 真机验收

1. 在宿主执行 `./dist/host/vmbridge.exe vm_snapshot_list`，核对名称、当前 UID 和父 UID。按 [安装步骤](guide.md#安装) 部署，检查来宾网络适配器断开。在 WSL 执行 `python3 -I scripts/check.py --live`，需要来宾响应和 SI 进程快照两项都成功；脚本通过 `si_catalog` 搜索 `list_processes`，再用 `si_call` 调用并从 `result.processes` 查找 System Informer。若 VMX 未通过 `VMTUNNEL_VMX` 配置，可传 `--vmx "/path/to/vm/机器.vmx"`。检查脚本用 VMX 提供诊断，实际连接目标由本机管道和配对身份决定。
2. 使用全新的文件名完成写入，调用 `guest_list_dir` 核对排序和翻页，用 `guest_search_files` 与按行 `guest_read_file` 读取命中行，再用 `guest_apply_patch` 生成新笔记并读回；同名输出和重复匹配应失败。用 `guest_file_hash` 比对 SHA-256，再用 `guest_process_snapshot` 保存进程快照并逐页读回。再次写入同名文件应失败。先退出命令行测试，再运行 `./codex-vm`。
3. 在来宾手动打开记事本，等两次 SI 刷新。依次调用 `si_catalog`（`kind` 取 `tools`、`resources`、`prompts`）搜索进程、模块、历史和事件相关项；用 `item` 读取所需项的完整 schema，再用 `si_call` 调用。确认可以分页浏览目录、读取资源和提示词、调用返回结构化提示（如需要驱动时 `needs_driver`）而不崩溃。关闭记事本后通过目录中的事件工具查找创建与退出。以实时目录返回的名称和字段为准，不要假设旧版固定工具名。
4. 用 `guest_event_log` 检查 Application 日志，若有更多记录则按返回的记录号继续。无事件时应返回空列表。关闭助手，再调 `vm_status` 应报告无应答。若写入中途失联，应先检查已写入的文件。桥接程序不会重发写请求。
5. 按 [1.4 安装与升级说明](../README.md#从旧版升级) 验证安装器：全新安装通过光盘根目录 `Install.cmd`，旧版升级先清理旧任务与进程、移走已有 `%ProgramFiles%\VMtunnel`，再运行 `Update.cmd`；确认它不合并旧程序、密钥、SI 配置或 `ida.json`，也不自动启动。随后以管理员身份运行新目录中的 `Start.cmd` 并批准一次 UAC；确认 `schtasks /Query /TN VMtunnel /V /FO LIST` 存在，并调用 `exec_command` 运行 `whoami /user`、`whoami /groups` 和 `powershell -NoProfile -Command "Get-Process vmguest,SystemInformer | Select-Object Name,Id,SessionId"`。预期返回 `privilege=system`、`elevated=true`、SYSTEM 用户和 `System Mandatory Level`，SI 和 `vmguest.exe` 均为 `NT AUTHORITY\SYSTEM`，SessionId 为当前交互会话而非 0，且不弹出 UAC。再用 `exec_command` 以 `yield_time_ms=50` 启动 `ping -n 2 127.0.0.1 >nul & echo session-done`，确认先返回 `session_id` 和 `running=true`；随后用 `write_stdin` 省略 `chars`、`yield_time_ms=5000` 轮询，确认 `running=false`、`exit_code=0`、输出含 `session-done` 且不再返回 `session_id`。另用 `vm-exec` 的 `timeout_seconds=1` 运行 `ping -n 6 127.0.0.1 >nul`，确认返回 `timed_out=true` 且没有残留 `cmd.exe`/`ping.exe`，随后调用 `vm_status` 验证串口会话仍可用。新安装还应核对全部 119 个 `AgentTools.Tools.<name>.Access` 为 `"1"`。
6. 在 SYSTEM 模式下调用 `exec_command_standard` 运行 `whoami /user & whoami /groups`，确认返回 `privilege=standard`、`elevated=false`、`integrity=medium`（或 `low`）以及 `user`/`user_sid`/`token_source`；输出应包含 Medium/Low 完整性 SID（`S-1-16-8192` 或 `S-1-16-4096`），不得出现 High/System（`S-1-16-12288`/`S-1-16-16384`），也不应弹出 UAC。再对 `vm-exec-limited` 做同一检查，确认返回 `privilege=limited` 且使用相同受限令牌路径。用 `exec_command_standard` 或 `vm-exec-limited` 启动一个良性测试程序（或在隔离虚拟机中启动待分析样本），再通过 SI 进程查询核对其令牌为交互用户的中等完整性而非 SYSTEM。若系统没有已登录的交互用户或无法取得交互令牌，两者都应失败并返回明确错误，而不是回退到 SYSTEM。
7. 使用安装账户的非提升令牌验证无法写入 `%ProgramFiles%\VMtunnel` 根目录、程序、SI 和配置文件，无法读取 `guest.json`；确认仍可在 `Notes`、`Samples`、`IdaReviews` 中新建、修改、删除临时文件，且普通用户可使用新版 `ida-review`。确认从旧版 `%LOCALAPPDATA%\VMtunnel` 启动 `vmstart.exe` 会被拒绝，不应放宽 Program Files 权限来恢复旧路径。
8. 在新安装或删除 `%ProgramFiles%\VMtunnel\ida.json` 后运行 `Start.cmd`，确认先弹出文件选择框。选择 IDA 的 `python311\python.exe` 并确认 `ida.json` 生成、`vm_status.ida_python_configured=true`；再运行 `%ProgramFiles%\VMtunnel\vmstart.exe --configure-ida` 选择 `idat.exe`，确认模式切换为 `idat`。取消选择时应只记录取消，不影响 VMtunnel 启动。
9. 准备一个已有 `.i64`（例如 `IdaReviews\<任务号>\review.i64` 或 `Notes\case.i64`）。先用 `guest_file_hash` 记录摘要；调用 `ida_python` 执行 `print(hex(idc.get_inf_attr(idc.INF_START_EA)))`，确认返回 `exit_code=0` 和地址。再执行会修改数据库的脚本（如重命名或添加注释），在 `save=false` 下确认摘要不变，在 `save=true` 下确认摘要变化。最后用 `timeout_seconds=1` 运行 `import time; time.sleep(10)`，确认 `timed_out=true`，并用 `si_catalog`/`si_call` 查询进程或 `vm-exec tasklist` 确认没有残留 `idat.exe`/`python.exe`，随后 `vm_status` 仍正常。

## 排错

| 现象 | 检查方式 |
| --- | --- |
| `open \\.\pipe\...` 失败 | 核对管道名称、开机状态、“该端是服务器”、“另一端是应用程序”、启动时连接和是否已有客户端。 |
| `guest not ready` | 检查来宾设备管理器的 COM 号、助手窗口及串口是否被其他程序占用。 |
| TLS 握手失败 | 检查来宾与宿主时钟和两端配对文件。证书在生成五年后到期。切换快照后须重新核对配对。 |
| `running=false` 或连接被拒 | 检查本次安装的 `SI\SystemInformer.exe`、同目录的 `simcp.exe` 和“代理工具”插件。确认二者在同一来宾登录会话中。检查来宾授权提示。SI 未运行时 `si_catalog` 只应列出 `system_informer_status`；若 SI 已启动但目录为空或调用失败，再核对 AgentTools 是否启用以及连接确认是否已批准。 |
| 登录后没有 `VMtunnel` 计划任务 | 查看 `%ProgramFiles%\VMtunnel\vmstart.log` 和 `schtasks /Query /TN VMtunnel /V /FO LIST`；确认首次 `Start.cmd` 的 UAC 已批准且账户属于管理员组。若只有 `HKCU\...\Run\VMtunnel`，说明计划任务创建失败，登录时仍需 UAC。 |
| 启动日志报找不到可用的 SYSTEM token | 确认提权进程已启用 `SeDebugPrivilege`；若系统启用了 LSA 保护导致无法读取 `lsass.exe`，启动器会尝试回退到 `winlogon.exe`（当前会话）、`services.exe`、`wininit.exe`。仍失败时检查安全软件或改用有管理员权限的账户。 |
| SI 与 `vmguest` 用户或会话不一致 | 查看 `vmstart.log` 中的 target session、SYSTEM token 来源和清理记录。确认旧普通用户实例已被结束，重新运行 `Start.cmd`；不要分别手工启动 SI 和 `vmguest.exe`。 |
| `Install.cmd` 或 `Update.cmd` 拒绝安装 | 检查 `%ProgramFiles%\VMtunnel` 是否已存在、`VMtunnel` 计划任务和 `HKCU\...\Run\VMtunnel` 是否已清理，以及 `vmstart`/`vmguest`/`simcp`/`SystemInformer` 是否仍在运行。不要放宽 Program Files 权限。 |
| `si_catalog` 找不到某个功能 | 先按 `kind` 分别查询 `tools`、`resources`、`prompts`，用 `query` 搜索并用 `offset`/`limit` 翻页；传 `item` 读取完整 schema。工具名以当前运行的 System Informer 目录为准，不要依赖旧版固定名称。 |
| `si_call` 返回 `result_too_large` | 结果超过 104 KiB 串口帧。读取该工具的完整 schema，缩小 `limit`、时间窗或字节范围后重试；资源读取也要确认返回体大小。 |
| `si_call` 返回 `needs_driver`、`needs_elevation` 或 `consent_required` | 这些是 System Informer 的结构化提示，不是桥接错误。核对 SI 权限、连接/工具确认以及 KSI 驱动状态；便携镜像未包含 SYS 驱动，依赖驱动的功能仍可调用但会返回 `needs_driver`。 |
| `exec_command_standard` 或 `vm-exec-limited` 报无法取得受限令牌 | 确认 `vmguest` 运行在当前交互会话（不是 Session 0），且目标用户已登录；SYSTEM 模式依赖 `SeTcbPrivilege`、`WTSQueryUserToken` 或同会话 `explorer.exe`。查看返回的 `token_source`、`integrity`、`user`；服务令牌会被拒绝，失败时不会回退到 SYSTEM。 |
| `exec_command` 报需要提权或 SYSTEM | `vmguest` 不是由 `vmstart` 以 SYSTEM 启动，或当前令牌未提升。需要一次性提权可用 `vm-exec` 触发 UAC；需要非提权会话可用 `exec_command_standard`。`exec_command` 不会自行请求 UAC。 |
| `write_stdin` 报 `unknown command session_id` | 检查来宾代理是否重启、运行会话是否已空闲 120 秒、命令是否已退出且输出排空，或未读输出是否已被回收。 |
| `exec_command` 持续返回 `running=true` 但没有新输出 | 命令可能正在等待输入或本来就没有输出。按需要向 `write_stdin` 传 `chars`，或省略 `chars` 轮询；确认 `exit_code` 仍为 null、`session_id` 仍存在后再继续，不要重复启动同一命令。 |
| 请求取消或超时 | 区分授权被拒、执行超时和通信失联。超时不能证明操作未发生。先查现有证据，避免重复提交。IDA 长分析使用独立的本地记录，按原任务号重新读取。 |
| `ida_python_configured=false` 或提示 `IDAPython path is not configured` | 在来宾运行 `%ProgramFiles%\VMtunnel\vmstart.exe --configure-ida`，选择 IDA 的 `python311\python.exe` 或 `idat.exe`；确认 `%ProgramFiles%\VMtunnel\ida.json` 存在且路径仍有效。 |
| `ida_python` 报 `idapro`、`idalib` 或许可错误 | 确认选择的是 IDA 9 自带的 `python311\python.exe`，安装目录含 `idalib.dll` 和 `idalib\python\idapro`，且许可对 SYSTEM 可用（安装目录中的 `ida.hexlic` 或机器级 `IDA_LICENSE`）。也可以改选 `idat.exe` 作为回退。 |
| `ida_python` 报没有写回 result 或数据库被锁 | 检查脚本是否调用了 `qexit`/`os._exit`；关闭占用数据库的 IDA 图形窗口后重试。`idat` 模式未写回结果时会附带 `ida.log` 末尾用于排查许可或启动错误。 |
| 查询返回记录过多 | `guest_event_log` 按返回的 `next_before_record_id` 继续；`si_catalog` 与 `vm_snapshot_list` 使用 `offset`/`limit`；`si_call` 按工具 schema 缩小参数范围，返回 `result_too_large` 时尤其不要直接重复相同请求。 |
| `vm_status` 正常但独立检查报管道占用 | 退出其他 CLI 或 Codex 会话后再运行。单一 MCP 进程会在多次调用间保留管道。 |
