"""WSL preflight for Workstation, plus optional live read-only checks."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
VMWARE = os.getenv("VMWARE")
VMRUN = Path(VMWARE) / "vmrun.exe" if VMWARE else None
PIPE = r"\\.\pipe\VMtunnel-W11"


def win(path):
    return subprocess.check_output(["wslpath", "-w", str(path.resolve())], text=True).strip()


def local_path(path):
    text = str(path)
    if re.match(r"^[A-Za-z]:\\", text):
        return Path(subprocess.check_output(["wslpath", "-u", text], text=True).strip())
    return Path(path)


def inspect(vmx):
    iso = ROOT / "dist/VMtunnel-guest.iso"
    print("来宾安装盘", win(iso) if iso.is_file() else "未打包")
    if not vmx.is_file():
        print("找不到目标配置", vmx)
        return False
    target = win(vmx)
    print("目标虚拟机", target)
    data = vmx.read_bytes().decode("ascii", errors="replace")
    # Read public serial settings only. Never print .vmx contents or encryption metadata.
    props = {key.lower(): value.lower() for key, value in re.findall(
        r'^\s*(serial\d+\.[\w.]+)\s*=\s*"([^"]*)"', data, flags=re.M | re.I)}
    devices = {key.split(".")[0] for key in props}
    ports = [p for p in sorted(devices) if props.get(p + ".present") == "true"
             and props.get(p + ".filetype") == "pipe"
             and props.get(p + ".filename") == PIPE.lower()
             and props.get(p + ".pipe.endpoint", "server") == "server"
             and props.get(p + ".startconnected", "true") == "true"]
    print("串行端口", ", ".join(ports) if ports else "未发现匹配配置，请在 Workstation 中核对", PIPE)
    if VMRUN is None or not VMRUN.is_file():
        print("未找到 vmrun.exe，请设置 VMWARE 指向 VMware Workstation 安装目录")
        return False
    status = subprocess.run([VMRUN, "-T", "ws", "list"], capture_output=True, timeout=12)
    if status.returncode:
        print("vmrun list 失败，退出码", status.returncode)
        return False
    running = any(target.casefold() in [s.strip().casefold() for s in
                  status.stdout.decode(enc, errors="replace").splitlines()] for enc in ("utf-8","gb18030"))
    print("vmrun", "目标正在运行" if running else "未列出运行中的目标")
    return bool(ports and running)


def call(tool, args=None):
    p = subprocess.run([ROOT / "dist/host/vmbridge.exe", tool, json.dumps(args or {})],
                       capture_output=True, text=True, timeout=125)
    if p.returncode:
        raise SystemExit(f"{tool} 调用失败 {p.stderr.strip()}")
    return json.loads(p.stdout)


def live():
    state = call("vm_status")
    if state.get("transport") != "vmware-serial" or not state.get("broker_installed"):
        raise SystemExit("来宾响应异常或缺少 SI\\simcp.exe")
    print("来宾已连接，时间", state.get("time_utc"))
    info = call("guest_system_info")
    print("来宾 Windows 版本", info["version"], "助手", state.get("vmguest"))
    logs = call("guest_event_log", {"channel": "Application", "limit": 1})
    print("来宾 Application 事件摘要查询成功，本次返回", logs["count"], "条")
    print("请查看来宾 System Informer 的连接确认窗口。", flush=True)
    if not call("si_status").get("running"):
        raise SystemExit("AgentTools 尚未响应。请确认来宾运行的是同一安装目录中的 System Informer，批准连接后重试。")
    catalog = call("si_catalog", {"kind": "tools", "query": "list_processes", "limit": 5})
    if not any(item.get("name") == "list_processes" for item in catalog.get("items", [])):
        raise SystemExit("si_catalog 中未找到 list_processes；请检查 AgentTools 配置。")
    response = call("si_call", {"kind": "tool", "target": "list_processes",
                                "arguments": {"name_contains": "SystemInformer", "limit": 5}})
    if response.get("is_error"):
        raise SystemExit(f"si_call list_processes 失败：{response.get('error')}")
    rows = response.get("result") or {}
    if not any((row.get("name") or "").lower() == "systeminformer.exe" for row in rows.get("processes", [])):
        raise SystemExit("没有在进程快照中找到 SystemInformer.exe")
    print("System Informer 进程查询通过。快照时间", rows.get("snapshot_time"), "暂停更新", rows.get("updates_paused"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    default_vmx = os.getenv("VMTUNNEL_VMX")
    parser.add_argument("--vmx", type=Path, default=Path(default_vmx) if default_vmx else None)
    parser.add_argument("--live", action="store_true", help="also check the paired guest and System Informer")
    opts = parser.parse_args()
    if opts.vmx is None:
        parser.error("请用 --vmx 指定虚拟机 .vmx 路径，或设置 VMTUNNEL_VMX")
    ready = inspect(local_path(opts.vmx))
    if opts.live:
        live()
    else:
        sys.exit(0 if ready else 1)
