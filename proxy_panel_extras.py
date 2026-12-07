# -*- coding: utf-8 -*-
"""proxy_panel_extras.py — 面板增强功能库（v7 迭代）
① 本机代理扫描接入（首次引导）
② doctor 自检/修复一键化
④ 日志增强辅助
⑥ CLI(agy) 支持与环境导出
"""
import os
import re
import socket
import subprocess
import sys

COMMON_PORTS = [7897, 7890, 7899, 10808, 1080, 2080, 8080, 10809]


def scan_system_proxy():
    """扫描系统代理设置（注册表 Internet Settings）。"""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            enable, _ = winreg.QueryValueEx(k, "ProxyEnable")
            try:
                server, _ = winreg.QueryValueEx(k, "ProxyServer")
            except FileNotFoundError:
                server = ""
        if enable and server:
            # ProxyServer 形如 127.0.0.1:7890 或 http=...;https=...
            if "=" in server:
                m = (re.search(r"https=([^;]+)", server, re.I)
                     or re.search(r"http=([^;]+)", server, re.I))
                if m:
                    server = m.group(1).strip()
                else:
                    server = server.split(";")[0].split("=")[-1].strip()
            server = re.sub(r"^https?://", "", server, flags=re.I).rstrip("/")
            host, _, port = server.rpartition(":")
            if port.isdigit():
                return {"source": "系统代理", "host": host or "127.0.0.1", "port": int(port)}
    except Exception:
        pass
    return None


def scan_env_proxy():
    """扫描环境变量代理。"""
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        v = os.environ.get(k)
        if v:
            m = re.match(r"(?:https?|socks5)://([^/:]+):(\d+)", v)
            if m:
                return {"source": "环境变量 %s" % k, "host": m.group(1), "port": int(m.group(2))}
    return None


def scan_common_ports(timeout=0.35):
    """扫描本机常见代理端口（探测 mihomo/clash/v2ray 系）。"""
    hits = []
    for port in COMMON_PORTS:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                hits.append(port)
            s.close()
        except Exception:
            pass
    return hits


def scan_verge_process_ports():
    """从 verge-mihomo 进程命令行提取监听端口（psutil 实现）。

    P2（2026-11-21）：wmic 已被 Win11 24H2 移除，旧实现会静默失效。
    psutil 缺失时回退 PowerShell Get-CimInstance。"""
    ports = []
    try:
        import psutil as _ps
        for p in _ps.process_iter(["name", "cmdline"]):
            try:
                if (p.info.get("name") or "").lower() != "verge-mihomo.exe":
                    continue
                for m in re.finditer(r"(?:mixed-port|port)[ =](\d+)",
                                     " ".join(p.info.get("cmdline") or [])):
                    ports.append(int(m.group(1)))
            except Exception:
                continue
        if ports:
            return sorted(set(ports))
    except Exception:
        pass
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-CimInstance Win32_Process -Filter \"Name='verge-mihomo.exe'\").CommandLine"],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW)
        for m in re.finditer(r"(?:mixed-port|port)[ =](\d+)", r.stdout or ""):
            ports.append(int(m.group(1)))
    except Exception:
        pass
    return sorted(set(ports))


def scan_local_proxy(verbose_hits=None):
    """汇总扫描: 返回第一个可用代理 {'source','host','port'} 或 None。
    顺序: 系统代理 → 环境变量 → mihomo 进程参数端口 → 常见端口连通性"""
    r = scan_system_proxy()
    if r:
        return r
    r = scan_env_proxy()
    if r:
        return r
    ports = scan_verge_process_ports() or scan_common_ports()
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.35)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                s.close()
                return {"source": "本机端口探测", "host": "127.0.0.1", "port": port}
            s.close()
        except Exception:
            pass
    return None


def find_agy():
    """发现 Antigravity CLI (agy.exe)：
    1) PATH 2) %LOCALAPPDATA%\agy\bin 3) App 目录旁 4) where 命令"""
    import shutil
    p = shutil.which("agy")
    if p:
        return p
    cands = [
        os.path.expandvars(r"%LOCALAPPDATA%\agy\bin\agy.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\antigravity\resources\bin\agy.exe"),
    ]
    for c in cands:
        if os.path.exists(c):
            return c
    try:
        r = subprocess.run(["where", "agy"], capture_output=True, timeout=5,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        for ln in (r.stdout or b"").decode("gbk", "replace").splitlines():
            ln = ln.strip()
            if ln.lower().endswith("agy.exe") and os.path.exists(ln):
                return ln
    except Exception:
        pass
    return None


def export_env_script(proxy_url, out_dir):
    """生成 agy-proxy.cmd：在带代理环境变量的终端里使用 agy CLI。"""
    url = str(proxy_url or "").strip()
    if not re.match(r"^(?:https?|socks5)://[A-Za-z0-9._:\[\]-]+(?::\d+)?$", url):
        raise ValueError("非法代理地址: %r" % (proxy_url,))
    try:
        from launch_antigravity import NO_PROXY_VALUE as _no_proxy
    except Exception:
        _no_proxy = "localhost,127.0.0.1,::1,[::1],192.168.0.0/16,10.0.0.0/8,172.16.0.0/12"
    cmd = os.path.join(out_dir, "agy-proxy.cmd")
    content = (
        "@echo off\r\n"
        "rem Antigravity CLI 代理包装器 —— 由 Antigravity Proxy Panel 生成\r\n"
        "rem 用法: agy-proxy.cmd [agy 参数...]\r\n"
        'set "HTTP_PROXY=%s"\r\n' % url +
        'set "HTTPS_PROXY=%s"\r\n' % url +
        'set "ALL_PROXY=%s"\r\n' % url +
        'set "http_proxy=%s"\r\n' % url +
        'set "https_proxy=%s"\r\n' % url +
        'set "all_proxy=%s"\r\n' % url +
        'set "GRPC_PROXY=%s"\r\n' % url +
        'set "grpc_proxy=%s"\r\n' % url +
        'set "NO_PROXY=%s"\r\n' % _no_proxy +
        'set "no_proxy=%s"\r\n' % _no_proxy +
        "where agy >nul 2>nul\r\n"
        "if errorlevel 1 (\r\n"
        "  echo [agy-proxy] 未找到 agy CLI，请确认已安装并加入 PATH\r\n"
        "  exit /b 1\r\n"
        ")\r\n"
        "agy %*\r\n"
    )
    with open(cmd, "w", encoding="gbk") as f:
        f.write(content)
    return cmd


def run_doctor(ctx):
    """体检: ctx 需提供 find_pipe/verge_running/launch_verge/api/find_main_group/test_current_exit。
    返回 {checks: [(项, 状态, 详情)], fixes: [已自动修复的动作], ok: bool}"""
    checks = []
    fixes = []
    # 1. Verge 进程
    vr = ctx["verge_running"]()
    checks.append(("Clash Verge 进程", "PASS" if vr else "FAIL", "运行中" if vr else "未运行"))
    # 2. mihomo 管道
    try:
        ctx["find_pipe"]()
        ctx["api"]("GET", "/version")
        checks.append(("mihomo 控制管道", "PASS", "version 探测通过"))
    except Exception as e:
        checks.append(("mihomo 控制管道", "FAIL", str(e)[:60]))
    # 3. 修复动作: Verge 没运行就拉起，等待管道与配置就绪后再恢复 18026 绑定
    if not vr:
        try:
            if ctx["launch_verge"]():
                import time
                for _ in range(20):
                    time.sleep(1)
                    if ctx["verge_running"]():
                        try:
                            ctx["find_pipe"]()
                            ctx["api"]("GET", "/version")
                        except Exception:
                            continue
                        fixes.append("已自动拉起 Clash Verge")
                        try:
                            from launch_antigravity import reconcile_runtime_listeners
                            ok_r, note_r = reconcile_runtime_listeners()
                            if ok_r:
                                fixes.append(note_r)
                        except Exception:
                            pass
                        break
        except Exception:
            pass
    # 4. 主组与美区节点
    try:
        resp = ctx["api"]("GET", "/proxies")
        grp = ctx["find_main_group"](resp)
        if grp:
            snap = ctx["api"]("GET", "/proxies/" + grp)
            n = len([m for m in snap.get("all", []) if re.search(r"美|🇺🇸", m)])
            checks.append(("美区节点组", "PASS", "主组 %s（%d 个美区节点）" % (grp, n)))
        else:
            checks.append(("美区节点组", "FAIL", "未找到含美区节点的 select 组"))
    except Exception as e:
        checks.append(("美区节点组", "FAIL", str(e)[:60]))
    # 5. Antigravity 程序
    apps = ctx["find_apps"]()
    checks.append(("Antigravity 程序", "PASS" if apps else "FAIL",
                   "、".join(a["label"] for a in apps) if apps else "未发现"))
    # 6. 出口环境
    try:
        r = ctx["test_current_exit"](check_google=False)
        ok = bool(r.get("clean"))
        checks.append(("出口环境", "PASS" if ok else "WARN",
                       "ip=%s %s" % (r.get("ip", "-"), r.get("country", "-"))))
    except Exception as e:
        checks.append(("出口环境", "WARN", str(e)[:50]))
    # P0-3（2026-11-21）：旧表达式 all(1 for ...) 恒为 True -> `True is False` -> ok 恒 False
    ok = (not any(s == "FAIL" for _, s, _ in checks)) and any(s == "PASS" for _, s, _ in checks)
    return {"checks": checks, "fixes": fixes, "ok": ok}
