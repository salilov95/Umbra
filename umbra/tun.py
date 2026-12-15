"""Windows TUN adapter. sing-box selects processes, Xray handles remote credentials."""
import ctypes
import json
import re
import subprocess
import sys
import threading
from pathlib import Path

from .store import exe_dir


def configuration(settings, forced_port):
    rules = [{"process_name": ["xray.exe", "sing-box.exe"], "outbound": "direct"},
             {"ip_is_private": True, "outbound": "direct"}]
    for key, tag in (("direct_apps", "direct"), ("proxy_apps", "forced")):
        if settings[key]:
            rules.append({"process_path_regex": [r"(?i)[\\/]" + re.escape(n) + "$" for n in settings[key]],
                          "outbound": tag})
    return {
        "log": {"level": "info"},
        "inbounds": [{"type": "tun", "interface_name": "Umbra",
                      "address": ["172.29.254.1/30", "fdfe:1234:abcd::1/126"],
                      "auto_route": True, "stack": "mixed", "dns_mode": "disabled"}],
        "outbounds": [{"type": "direct", "tag": "direct"}] + [
            {"type": "socks", "tag": tag, "server": "127.0.0.1", "server_port": port}
            for tag, port in (("normal", settings["socks_port"]), ("forced", forced_port))],
        "route": {"auto_detect_interface": True, "rules": rules, "final": "normal"},
    }


def attach_inbound(config, port):
    config["inbounds"].append(dict(config["inbounds"][0], tag="apps-in", port=port))
    config["routing"]["rules"].insert(0, {"type": "field", "inboundTag": ["apps-in"],
                                          "outboundTag": "proxy"})


def kill_on_close(proc):
    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION, Windows x64. Keep the handle in Umbra only.
    k = ctypes.windll.kernel32
    k.CreateJobObjectW.restype = ctypes.c_void_p
    job = ctypes.c_void_p(k.CreateJobObjectW(None, None))
    limits = ctypes.create_string_buffer(144)
    ctypes.c_uint32.from_buffer(limits, 16).value = 0x2000
    if not job or not k.SetInformationJobObject(job, 9, limits, len(limits)) or not (
            k.AssignProcessToJobObject(job, ctypes.c_void_p(proc._handle))):
        error = ctypes.WinError()
        if job:
            k.CloseHandle(job)
        raise error
    return job


class Tunnel:
    proc = job = None

    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def start(self, settings, port):
        if sys.platform != "win32" or not ctypes.windll.shell32.IsUserAnAdmin():
            raise OSError("Для TUN закройте Umbra и запустите её от имени администратора")
        root = exe_dir() or Path(__file__).resolve().parents[1] / "dist"
        exe = root / "tun" / "sing-box.exe"
        if not exe.is_file():
            raise OSError("Для TUN установите полную версию Umbra с sing-box")
        ready = threading.Event()
        errors = []
        proc = self.proc = subprocess.Popen(
            [str(exe), "run", "-c", "stdin"], cwd=exe.parent, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
            errors="replace", creationflags=subprocess.CREATE_NO_WINDOW)

        def read():
            for line in proc.stdout:
                if "sing-box started" in line:
                    ready.set()
                if "FATAL" in line:
                    errors.append(line.strip())
            ready.set()

        try:
            self.job = kill_on_close(proc)
            threading.Thread(target=read, daemon=True).start()
            with proc.stdin:
                proc.stdin.write(json.dumps(configuration(settings, port)))
            if not ready.wait(15) or errors or not self.running():
                raise OSError(errors[-1] if errors else "TUN не запустился")
        except Exception:
            self.stop()
            raise

    def stop(self):
        if self.job:
            ctypes.windll.kernel32.CloseHandle(self.job)
            self.job = None
        elif self.running():
            self.proc.terminate()
        if self.proc:
            self.proc.wait(timeout=5)
        self.proc = None
