"""Create private local artifacts in WSL, with the VM's identity only on the ISO."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
DIST = ROOT / "dist"
SRC = Path(os.getenv("SI_SRC", Path.home() / "systeminformer"))
VMWARE = os.getenv("VMWARE")
VM = Path(VMWARE) if VMWARE else None
PACKAGE = "SystemInformer-zhCN-v4-x64"


def agenttools_names(blob):
    schemas = [json.loads(raw) for raw in re.findall(rb'\{"name":"[a-z][^\x00]+', blob)
               if b'"inputSchema"' in raw]
    names = {s["name"] for s in schemas}
    if len(schemas) != len(names) or not {"system_informer_status", "list_processes"} <= names:
        raise ValueError("Unexpected AgentTools release")
    return names


def check_agenttools_settings(config, names):
    if (config.get("KsiEnable") != "0" or config.get("AgentTools.Enabled") != "1" or
            config.get("AgentTools.ConfirmConnections") != "1" or
            config.get("AgentTools.AllowSandboxedClients") != "0"):
        raise ValueError("AgentTools base settings mismatch")
    if any(config.get(f"AgentTools.Tools.{name}.Access") != "1" for name in names):
        raise ValueError("AgentTools tool enablement check failed")


def stage_si(target):
    with zipfile.ZipFile(SRC / "release" / (PACKAGE + ".zip")) as archive:
        for name in archive.namelist():
            rel = Path(name).relative_to(PACKAGE)
            if ".." in rel.parts:
                raise ValueError(name)
            if name.endswith("/") or rel.parts[0] == "ksi-development" or rel.suffix.lower() == ".sys":
                continue
            dest = target / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(archive.read(name))
    shutil.copyfile(BUILD / "simcp.exe", target / "simcp.exe")
    # Use the actual v4 plug-in's published schemas to enable every tool in
    # this portable copy only. Tool-level confirmation defaults stay untouched.
    blob = (target / "plugins/AgentTools.dll").read_bytes()
    names = agenttools_names(blob)
    settings = target / "SystemInformer.exe.settings.json"
    config = json.loads(settings.read_bytes())
    confirms = {key: value for key, value in config.items()
                if key.startswith("AgentTools.Tools.") and key.endswith(".Confirm")}
    config.update({"KsiEnable": "0", "AgentTools.Enabled": "1",
                   "AgentTools.ConfirmConnections": "1", "AgentTools.AllowSandboxedClients": "0"})
    for name in sorted(names):
        config[f"AgentTools.Tools.{name}.Access"] = "1"
    check_agenttools_settings(config, names)
    if {key: value for key, value in config.items()
            if key.startswith("AgentTools.Tools.") and key.endswith(".Confirm")} != confirms:
        raise ValueError("AgentTools confirmation settings changed")
    settings.write_text(json.dumps(config, indent=2) + "\n")
    print(f"AgentTools: all {len(names)} tools enabled in portable copy; confirmation defaults preserved")


def stage(root):
    guest = root / "Guest"
    guest.mkdir(parents=True)
    stage_si(guest / "SI")
    shutil.copyfile(BUILD / "vmguest.exe", guest / "vmguest.exe")
    shutil.copyfile(BUILD / "vmstart.exe", guest / "vmstart.exe")
    shutil.copyfile(BUILD / "pair/guest.json", guest / "guest.json")
    for path in ("Install.cmd", "Install.ps1", "Update.cmd", "Start.cmd"):
        dest = root if path in ("Install.cmd", "Install.ps1", "Update.cmd") else guest
        (dest / path).write_bytes((ROOT / "packaging" / path).read_text().replace("\n", "\r\n").encode("ascii"))
    shutil.copyfile(BUILD / "NOTICE.txt", guest / "NOTICE.txt")


def pack():
    if VM is None:
        raise SystemExit("Set VMWARE to the VMware Workstation directory containing mkisofs.exe")
    os.umask(0o077)
    DIST.mkdir(exist_ok=True)
    host = DIST / "host"
    host.mkdir(exist_ok=True)
    shutil.copyfile(BUILD / "vmbridge.exe", host / "vmbridge.exe")
    (host / "vmbridge.exe").chmod(0o700)
    shutil.copyfile(BUILD / "pair/host.json", host / "host.json")
    (host / "host.json").chmod(0o600)
    shutil.copyfile(BUILD / "NOTICE.txt", host / "NOTICE.txt")
    iso = DIST / "VMtunnel-guest.iso"
    # Workstation's mkisofs expects a drive path, not a Linux path.
    with tempfile.TemporaryDirectory(prefix="vmt-media-", dir=VM.parent) as d:
        tmp = Path(d)
        stage(tmp / "media")
        subprocess.run([VM / "mkisofs.exe", "-quiet", "-iso-level", "3", "-J", "-joliet-long",
                        "-V", "VMTUNNEL", "-o", "guest.iso", "media"], cwd=d, check=True)
        shutil.copyfile(tmp / "guest.iso", iso)
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["7z", "x", "-bd", "-o" + d, iso], check=True, stdout=subprocess.DEVNULL)
        image = Path(d)
        for name in ("Install.cmd", "Install.ps1", "Update.cmd", "Guest/Start.cmd", "Guest/guest.json", "Guest/vmstart.exe", "Guest/SI/SystemInformer.exe",
                     "Guest/SI/plugins/AgentTools.dll", "Guest/SI/simcp.exe", "Guest/vmguest.exe"):
            if not (image / name).is_file():
                raise ValueError(f"ISO missing {name}")
        names = agenttools_names((image / "Guest/SI/plugins/AgentTools.dll").read_bytes())
        config = json.loads((image / "Guest/SI/SystemInformer.exe.settings.json").read_bytes())
        check_agenttools_settings(config, names)
        identity = json.loads((image / "Guest/guest.json").read_bytes())
        key = json.loads((host / "host.json").read_bytes())
        if identity["Peer"] != key["Cert"] or key["Peer"] != identity["Cert"] or key["Key"].encode() in iso.read_bytes():
            raise ValueError("media pairing check failed")
        for path, src in (("Guest/SI/simcp.exe", "simcp.exe"), ("Guest/vmguest.exe", "vmguest.exe"), ("Guest/vmstart.exe", "vmstart.exe")):
            if (image / path).read_bytes() != (BUILD / src).read_bytes():
                raise ValueError(f"media mismatch {path}")
    (DIST / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(DIST)}\n"
        for p in (host / "vmbridge.exe", iso)))
    print("Checked ISO content and pairing:", iso)


if __name__ == "__main__":
    pack()
