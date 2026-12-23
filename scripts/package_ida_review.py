"""Build data-only distribution media for the local IDA helper, with no keys or autorun."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VMWARE = os.getenv("VMWARE")
OUTPUT = ROOT / "dist" / "VMtunnel-IDA.iso"


def main():
    if not VMWARE:
        raise SystemExit("Set VMWARE to the VMware Workstation directory containing mkisofs.exe")
    vmware = Path(VMWARE)
    os.umask(0o077)
    OUTPUT.parent.mkdir(exist_ok=True)
    files = {
        "ida-review.exe": ROOT / "build/ida-review/ida-review.exe",
        "NOTICE.txt": ROOT / "build/ida-review/NOTICE.txt",
        "guide.md": ROOT / "docs/ida-review.md",
        "review.idc": ROOT / "internal/idareview/review.idc",
    }
    with tempfile.TemporaryDirectory(prefix="ida-media-", dir=vmware.parent) as tmp:
        stage = Path(tmp) / "media"
        stage.mkdir()
        for name, src in files.items():
            shutil.copyfile(src, stage / name)
        subprocess.run([vmware / "mkisofs.exe", "-quiet", "-iso-level", "3", "-J", "-V",
                        "IDA_REVIEW", "-o", "review.iso", "media"], cwd=tmp, check=True)
        image = Path(tmp) / "review.iso"
        with tempfile.TemporaryDirectory(dir=OUTPUT.parent) as dest:
            check = Path(dest) / "contents"
            subprocess.run(["7z", "x", "-bd", "-o" + str(check), image],
                           check=True, stdout=subprocess.DEVNULL)
            if {p.name for p in check.iterdir()} != set(files):
                raise ValueError("Unexpected files on IDA media")
            for name, src in files.items():
                if (check / name).read_bytes() != src.read_bytes():
                    raise ValueError(f"Media mismatch for {name}")
            ready = Path(dest) / "verified.iso"
            shutil.copyfile(image, ready)
            ready.replace(OUTPUT)
    print(hashlib.sha256(OUTPUT.read_bytes()).hexdigest(), OUTPUT)


if __name__ == "__main__":
    main()
