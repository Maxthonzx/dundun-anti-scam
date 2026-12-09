#!/usr/bin/env python3
"""跨平台服务管理脚本：支持 backend / tunnel / wechat(后端 + 公网隧道)。"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"

BACKEND_PID_FILE = RUNTIME / "backend.pid"
BACKEND_LOG_FILE = RUNTIME / "backend.log"

TUNNEL_PID_FILE = RUNTIME / "tunnel.pid"
TUNNEL_LOG_FILE = RUNTIME / "tunnel.log"
TUNNEL_URL_FILE = RUNTIME / "tunnel.url"
TUNNEL_PROVIDER_FILE = RUNTIME / "tunnel.provider"


def detect_python() -> str:
    candidates = [
        ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python"),
        ROOT / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python"),
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return sys.executable


PYTHON = detect_python()


def _read_text(path: Path) -> str:
    if not path.exists():
        return ""
    for enc in ("utf-8", "utf-8-sig", "utf-16", "latin-1"):
        try:
            return path.read_text(encoding=enc).strip()
        except Exception:
            continue
    return ""


def read_pid(path: Path) -> int | None:
    raw = _read_text(path)
    if not raw:
        return None
    match = re.search(r"(\d+)", raw)
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def is_running(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def stop_pid(pid: int) -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            return


def start_backend(host: str = "127.0.0.1", port: int = 8000) -> None:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    pid = read_pid(BACKEND_PID_FILE)
    if is_running(pid):
        print(f"后端已在运行，PID={pid}")
        return

    cmd = [PYTHON, "-m", "uvicorn", "main:app", "--host", host, "--port", str(port)]
    with BACKEND_LOG_FILE.open("w", encoding="utf-8") as log_f:
        kwargs: dict = {
            "cwd": str(ROOT),
            "stdout": log_f,
            "stderr": subprocess.STDOUT,
        }
        if os.name == "nt":
            kwargs["creationflags"] = (
                subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
            )
        else:
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **kwargs)

    write_text(BACKEND_PID_FILE, f"{proc.pid}\n")
    print(f"后端已启动，PID={proc.pid}（日志：{BACKEND_LOG_FILE}）")


def stop_backend() -> None:
    pid = read_pid(BACKEND_PID_FILE)
    if not pid:
        print("后端未运行")
        BACKEND_PID_FILE.unlink(missing_ok=True)
        return

    if is_running(pid):
        stop_pid(pid)
        print(f"后端已停止，PID={pid}")
    else:
        print(f"后端 PID 文件存在但进程不在运行（PID={pid}）")

    BACKEND_PID_FILE.unlink(missing_ok=True)


def detect_tunnel_provider() -> str | None:
    preferred = os.getenv("TUNNEL_PROVIDER", "").strip().lower()
    if preferred in ("cloudflared", "ngrok"):
        if shutil.which(preferred):
            return preferred
        raise RuntimeError(f"已指定 TUNNEL_PROVIDER={preferred}，但系统未安装该命令")

    if shutil.which("cloudflared"):
        return "cloudflared"
    if shutil.which("ngrok"):
        return "ngrok"
    return None


def start_tunnel(port: int = 8000) -> None:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    pid = read_pid(TUNNEL_PID_FILE)
    if is_running(pid):
        provider = _read_text(TUNNEL_PROVIDER_FILE) or "unknown"
        print(f"隧道已在运行({provider})，PID={pid}")
        return

    provider = detect_tunnel_provider()
    if not provider:
        raise RuntimeError("未找到 cloudflared 或 ngrok，请先安装其中一个")

    if provider == "ngrok":
        cmd = ["ngrok", "http", str(port), "--log", "stdout", "--log-format", "logfmt"]
    else:
        cmd = ["cloudflared", "tunnel", "--url", f"http://127.0.0.1:{port}", "--no-autoupdate"]

    with TUNNEL_LOG_FILE.open("w", encoding="utf-8") as log_f:
        kwargs: dict = {
            "cwd": str(ROOT),
            "stdout": log_f,
            "stderr": subprocess.STDOUT,
        }
        if os.name == "nt":
            kwargs["creationflags"] = (
                subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
            )
        else:
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **kwargs)

    write_text(TUNNEL_PID_FILE, f"{proc.pid}\n")
    write_text(TUNNEL_PROVIDER_FILE, f"{provider}\n")
    print(f"{provider} 已启动，PID={proc.pid}")


def stop_tunnel() -> None:
    pid = read_pid(TUNNEL_PID_FILE)
    if not pid:
        print("隧道未运行")
        for f in (TUNNEL_PID_FILE, TUNNEL_PROVIDER_FILE, TUNNEL_URL_FILE):
            f.unlink(missing_ok=True)
        return

    if is_running(pid):
        stop_pid(pid)
        print(f"隧道已停止，PID={pid}")
    else:
        print(f"隧道 PID 文件存在但进程不在运行（PID={pid}）")

    for f in (TUNNEL_PID_FILE, TUNNEL_PROVIDER_FILE, TUNNEL_URL_FILE):
        f.unlink(missing_ok=True)


def resolve_tunnel_url(retries: int = 12, delay: float = 1.0) -> str:
    provider = _read_text(TUNNEL_PROVIDER_FILE).strip()
    if not provider:
        return ""

    url = ""
    for _ in range(retries):
        if provider == "ngrok":
            try:
                with urllib.request.urlopen("http://127.0.0.1:4040/api/tunnels", timeout=2) as r:
                    data = json.loads(r.read().decode("utf-8", errors="ignore"))
                for t in data.get("tunnels", []):
                    pu = str(t.get("public_url", ""))
                    if pu.startswith("https://"):
                        url = pu
                        break
            except Exception:
                pass
        elif provider == "cloudflared":
            text = _read_text(TUNNEL_LOG_FILE)
            matches = re.findall(r"https://[-a-z0-9]+\.trycloudflare\.com", text)
            if matches:
                url = matches[-1]

        if url:
            break
        time.sleep(delay)

    if url:
        write_text(TUNNEL_URL_FILE, f"{url}\n")
    return url


def print_status(service: str) -> None:
    if service in ("backend", "wechat"):
        bpid = read_pid(BACKEND_PID_FILE)
        br = is_running(bpid)
        print(f"[backend] {'RUNNING' if br else 'STOPPED'}" + (f" PID={bpid}" if bpid else ""))

    if service in ("tunnel", "wechat"):
        tpid = read_pid(TUNNEL_PID_FILE)
        tr = is_running(tpid)
        provider = _read_text(TUNNEL_PROVIDER_FILE).strip()
        tunnel_label = f" ({provider})" if provider else ""
        print(f"[tunnel{tunnel_label}] {'RUNNING' if tr else 'STOPPED'}" + (f" PID={tpid}" if tpid else ""))
        url = _read_text(TUNNEL_URL_FILE).strip()
        if url:
            print(f"[tunnel url] {url}")


def start_service(service: str, port: int = 8000, open_browser: bool = False) -> None:
    if service == "backend":
        print("== 启动后端服务 ==")
        start_backend(port=port)
    elif service == "tunnel":
        print("== 启动公网隧道 ==")
        start_tunnel(port=port)
        url = resolve_tunnel_url()
        if url:
            print(f"公网地址: {url}")
            print(f"微信回调 URL: {url}/wechat")
        else:
            print(f"未获取到公网地址，请查看日志: {TUNNEL_LOG_FILE}")
    else:
        print("== 启动后端服务 ==")
        start_backend(port=port)
        print("== 启动公网隧道 ==")
        start_tunnel(port=port)
        url = resolve_tunnel_url()
        if url:
            print(f"公网地址: {url}")
            print(f"微信回调 URL: {url}/wechat")
        else:
            print(f"未获取到公网地址，请查看日志: {TUNNEL_LOG_FILE}")
        admin_url = f"http://127.0.0.1:{port}/admin/invites"
        if open_browser:
            try:
                webbrowser.open(admin_url)
            except Exception:
                pass
        print(f"管理后台: {admin_url}")


def stop_service(service: str) -> None:
    if service == "backend":
        print("== 关闭后端服务 ==")
        stop_backend()
    elif service == "tunnel":
        print("== 关闭公网隧道 ==")
        stop_tunnel()
    else:
        print("== 关闭公网隧道 ==")
        stop_tunnel()
        print("== 关闭后端服务 ==")
        stop_backend()


def restart_service(service: str, port: int = 8000) -> None:
    stop_service(service)
    time.sleep(1)
    start_service(service, port=port)


def main() -> int:
    parser = argparse.ArgumentParser(description="跨平台服务管理（backend / tunnel / wechat）")
    parser.add_argument("action", choices=["start", "stop", "restart", "status"], help="操作动作")
    parser.add_argument(
        "service",
        choices=["backend", "tunnel", "wechat"],
        nargs="?",
        default="wechat",
        help="目标服务：backend / tunnel / wechat（默认 wechat）",
    )
    parser.add_argument("--port", type=int, default=8000, help="后端监听端口，默认 8000")
    args = parser.parse_args()

    try:
        if args.action == "start":
            start_service(args.service, port=args.port)
        elif args.action == "stop":
            stop_service(args.service)
        elif args.action == "restart":
            restart_service(args.service, port=args.port)
        else:
            print_status(args.service)
        return 0
    except Exception as exc:
        print(f"执行失败：{exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
