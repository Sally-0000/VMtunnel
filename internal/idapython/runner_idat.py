import io
import json
import os
import sys
import traceback

import idaapi

try:
    import idc
except BaseException:
    idc = None

try:
    import ida_loader
except BaseException:
    ida_loader = None

MAX_OUTPUT = 64 * 1024
PRELOAD = (
    "idc", "idautils", "idaapi", "ida_hexrays", "ida_funcs", "ida_bytes",
    "ida_name", "ida_segment", "ida_xref", "ida_lines", "ida_typeinf",
    "ida_nalt", "ida_entry", "ida_idaapi", "ida_auto", "ida_loader",
    "ida_kernwin", "ida_pro",
)


class Capture(io.TextIOBase):
    encoding = "utf-8"
    errors = "replace"

    def __init__(self, limit=MAX_OUTPUT):
        self.limit = limit
        self.parts = []
        self.size = 0
        self.truncated = False

    def write(self, value):
        if not isinstance(value, str):
            value = str(value)
        data = value.encode("utf-8", "replace")
        remaining = self.limit - self.size
        if remaining <= 0:
            if data:
                self.truncated = True
            return len(value)
        if len(data) > remaining:
            data = data[:remaining]
            self.truncated = True
        self.parts.append(data)
        self.size += len(data)
        return len(value)

    def flush(self):
        return None

    def isatty(self):
        return False

    def value(self):
        return b"".join(self.parts).decode("utf-8", "replace")


def namespace():
    ns = {"__name__": "__main__", "__file__": "<vmtunnel-idapython>"}
    for name in PRELOAD:
        try:
            ns[name] = __import__(name)
        except BaseException:
            pass
    return ns


def write_result(path, exit_code, stdout, stderr):
    data = {
        "exit_code": exit_code,
        "stdout": stdout.value(),
        "stderr": stderr.value(),
        "stdout_truncated": stdout.truncated,
        "stderr_truncated": stderr.truncated,
    }
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False)
    os.replace(temporary, path)


def main():
    with open(os.environ["VMTUNNEL_IDA_REQUEST"], "r", encoding="utf-8") as stream:
        request = json.load(stream)
    stdout = Capture()
    stderr = Capture()
    old_stdout, old_stderr = sys.stdout, sys.stderr
    exit_code = 0
    sys.stdout, sys.stderr = stdout, stderr
    try:
        if hasattr(idaapi, "auto_wait"):
            idaapi.auto_wait()
        ns = namespace()
        exec(compile(request["code"], "<vmtunnel-idapython>", "exec"), ns, ns)
    except SystemExit as exc:
        if exc.code is None:
            exit_code = 0
        elif isinstance(exc.code, int):
            exit_code = exc.code
        else:
            print(exc.code, file=sys.stderr)
            exit_code = 1
    except BaseException:
        traceback.print_exc()
        exit_code = 1
    finally:
        try:
            if request.get("save", False):
                if ida_loader is None or not ida_loader.save_database():
                    raise RuntimeError("ida_loader.save_database failed")
            else:
                import ida_idp
                ida_idp.process_config_directive("ABANDON_DATABASE=YES")
        except BaseException:
            traceback.print_exc()
            exit_code = 1
        sys.stdout, sys.stderr = old_stdout, old_stderr
    write_result(request["result"], exit_code, stdout, stderr)
    try:
        idaapi.qexit(0)
    except BaseException:
        pass


if __name__ == "__main__":
    main()
