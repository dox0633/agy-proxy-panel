# -*- coding: utf-8 -*-
"""launch_antigravity.py — 前置启动器（18026 进程级隔离 + TUN 只读共存）
流程: 检查 18026 (acc6-listener) 是否就绪且干净 -> 未绑定则按优先级绑定干净美区节点到
      18026（绝不改动机主主组与 TUN 状态）-> 注入代理环境变量与 --proxy-server/--disable-quic 启动。
用法: python launch_antigravity.py [--probe-all] [--no-launch] [--shortcut]
"""
import base64, ctypes, json, os, re, subprocess, sys, threading, time
import urllib.parse

# 保护 mihomo 配置读写与热加载的进程内互斥锁（防切节点/扫描/优选 IP 并发互踩）
RELOAD_LOCK = threading.RLock()

try:
    import requests as _requests
except Exception:
    _requests = None

BS = chr(92)
PIPE = ""   # 运行时由 find_pipe() 自动发现（verge-mihomo 命名管道含机器哈希）
VERGE_DEFAULT_SECRET = "set-your-secret"  # Clash Verge Rev 出厂默认值（官方源码常量，非个人数据）
SECRET = VERGE_DEFAULT_SECRET
MIXED = "http://127.0.0.1:7897"  # 兜底 mixed-port（运行时自动从 mihomo 读取）
LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "launch_log.txt")

# NO_PROXY 统一值（2026-11-21 P2：面板与 CLI 两套注入口径合并；内网段必须绕过，
# 否则 IDE ↔ language_server 的本地 RPC 与局域网访问会被代理化）
NO_PROXY_VALUE = ("localhost,127.0.0.1,::1,[::1],"
                  "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12")

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "Chrome/131.0 Safari/537.36")

APPS = []  # 运行时由 find_apps() 自动发现

REGION_MARKERS = [
    "not available in your country", "not available in your region",
    "unavailable in your country", "unavailable in your region",
    "isn't available in", "isn’t available in",
    "unsupported country", "不支持您所在", "所在的国家或地区", "目前不向你",
]

k32 = ctypes.windll.kernel32  # 兼容旧脚本引用；pipe_http 用下面的私有实例 _k32

# ---- pipe_http 专用内核接口（2026-11-21 P1-7：私有实例 + use_last_error，
#      不污染共享 windll 的全局签名；OVERLAPPED 超时读写的类型契约）----
_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateFileW.restype = ctypes.c_void_p
_k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong,
                             ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p]
_k32.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
                          ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p]
_k32.WriteFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
                           ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p]
_k32.GetOverlappedResult.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                     ctypes.POINTER(ctypes.c_ulong), ctypes.c_int]
_k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
_k32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_k32.CloseHandle.argtypes = [ctypes.c_void_p]

_FILE_FLAG_OVERLAPPED = 0x40000000
_GENERIC_RW = 0xC0000000
_OPEN_EXISTING = 3
_ERROR_IO_PENDING = 997
_WAIT_OBJECT_0 = 0
_PIPE_TIMEOUT_MS = 10000  # 单次 IO 等待上限；mihomo 挂起时不再永久阻塞调用线程


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_void_p), ("InternalHigh", ctypes.c_void_p),
                ("Offset", ctypes.c_ulong), ("OffsetHigh", ctypes.c_ulong),
                ("hEvent", ctypes.c_void_p)]


def _drain_overlapped(h, ov):
    """审计修正（2026-11-21）：CancelIoEx 后被取消的操作仍会异步完成并向
    OVERLAPPED 写回完成状态——必须等它真正结束，结构才能出作用域，否则
    内核写已释放内存（原生堆损坏，进程崩溃）。bWait=1 阻塞到完成为止。"""
    try:
        n = ctypes.c_ulong(0)
        _k32.GetOverlappedResult(h, ctypes.byref(ov), ctypes.byref(n), 1)
    except Exception:
        pass


def _ov_read(h, size, deadline):
    """OVERLAPPED ReadFile（hEvent=NULL 时完成信号落在命名管道句柄上）。"""
    buf = ctypes.create_string_buffer(size)
    n = ctypes.c_ulong(0)
    ov = _OVERLAPPED()
    if _k32.ReadFile(h, buf, size, ctypes.byref(n), ctypes.byref(ov)):
        return buf.raw[:n.value]
    if ctypes.get_last_error() != _ERROR_IO_PENDING:
        return b""
    remain = int((deadline - time.time()) * 1000)
    if remain <= 0 or _k32.WaitForSingleObject(h, remain) != _WAIT_OBJECT_0:
        _k32.CancelIoEx(h, None)
        _drain_overlapped(h, ov)  # 等 IRP 终结，OVERLAPPED 才能安全释放
        return b""
    n2 = ctypes.c_ulong(0)
    if not _k32.GetOverlappedResult(h, ctypes.byref(ov), ctypes.byref(n2), 0):
        return b""
    return buf.raw[:n2.value]


def _ov_write(h, data, deadline):
    n = ctypes.c_ulong(0)
    ov = _OVERLAPPED()
    if _k32.WriteFile(h, data, len(data), ctypes.byref(n), ctypes.byref(ov)):
        return n.value == len(data)
    if ctypes.get_last_error() != _ERROR_IO_PENDING:
        return False
    remain = int((deadline - time.time()) * 1000)
    if remain <= 0 or _k32.WaitForSingleObject(h, remain) != _WAIT_OBJECT_0:
        _k32.CancelIoEx(h, None)
        _drain_overlapped(h, ov)  # 与 _ov_read 一致：等待 IRP 终结再释放 OVERLAPPED/缓冲区，防堆损坏
        return False
    n2 = ctypes.c_ulong(0)
    if not _k32.GetOverlappedResult(h, ctypes.byref(ov), ctypes.byref(n2), 0):
        return False
    return n2.value == len(data)


def _decode_chunked(raw):
    """严格 chunked 解码（字节级；修复旧实现把正文中的纯 hex 行当块头丢弃）。"""
    out, data = bytearray(), raw
    while True:
        i = data.find(b"\r\n")
        if i < 0:
            break
        head = data[:i].split(b";")[0].strip()
        try:
            size = int(head, 16)
        except ValueError:
            return raw  # 非 chunked 格式，原样返回
        if size == 0:
            break
        start = i + 2
        out += data[start:start + size]
        data = data[start + size:]
        if data.startswith(b"\r\n"):
            data = data[2:]
    return bytes(out)


def _pipe_open():
    """发现并打开 mihomo 命名管道。返回 (handle, err)。"""
    pipe = find_pipe()
    if pipe:
        h = _k32.CreateFileW(pipe, _GENERIC_RW, 0, None, _OPEN_EXISTING,
                             _FILE_FLAG_OVERLAPPED, None)
        if h not in (None, 0, 0xFFFFFFFFFFFFFFFF):
            return h, None
    # 缓存的管道名失效（重启/换会话），重新发现一次
    global _pipe_name
    _pipe_name = None
    pipe = find_pipe()
    if not pipe:
        return None, "未找到 verge-mihomo 管道（Clash Verge 未运行？）"
    h = _k32.CreateFileW(pipe, _GENERIC_RW, 0, None, _OPEN_EXISTING,
                         _FILE_FLAG_OVERLAPPED, None)
    if h in (None, 0, 0xFFFFFFFFFFFFFFFF):
        return None, "CreateFileW failed err=%d" % ctypes.get_last_error()
    return h, None


def refresh_secret():
    """从 mihomo 运行时配置读取 secret（2026-11-21 P1-8 换机/改密自适应）。"""
    global SECRET
    try:
        path = find_runtime_config()
        if path:
            import yaml
            with open(path, encoding="utf-8") as f:
                cfg = yaml.safe_load(f) or {}
            s = cfg.get("secret")
            if isinstance(s, str) and s:
                SECRET = s
                return True
    except Exception:
        pass
    return False


def pipe_http(method, path, body=None, _retried=False):
    """mihomo REST over 命名管道。

    2026-11-21 重写：
      1) OVERLAPPED IO + 总超时：mihomo 挂起时返回错误而不是永久阻塞（P1-7）；
      2) 严格 chunked 解码（字节级）：正文含纯数字行不再丢数据；
      3) 401 时自动从运行时配置刷新 secret 并重试一次（P1-8）。
    """
    deadline = time.time() + 15.0
    h, err = _pipe_open()
    if h is None:
        raise OSError(err)
    try:
        req = "%s %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n" % (method, path, SECRET)
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            req += "Content-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(data)
            req = req.encode() + data
        else:
            req += "Connection: close\r\n\r\n"
            req = req.encode()
        if not _ov_write(h, req, deadline):
            raise OSError("管道写入失败（超时或断开）")
        chunks, head_done, content_len, is_chunked, body_start, total = [], False, None, False, None, 0
        while True:
            piece = _ov_read(h, 65536, deadline)
            if not piece:
                break
            chunks.append(piece)
            total += len(piece)
            if not head_done:
                blob = b"".join(chunks)
                head_end = blob.find(b"\r\n\r\n")
                if head_end > 0:
                    head_done = True
                    body_start = head_end + 4
                    head_part = blob[:head_end]
                    m = re.search(rb"Content-Length:\s*(\d+)", head_part, re.I)
                    if m:
                        content_len = int(m.group(1))
                    if re.search(rb"Transfer-Encoding:\s*chunked", head_part, re.I):
                        is_chunked = True
            if head_done:
                if content_len is not None and (total - body_start) >= content_len:
                    break
                if is_chunked:
                    body_cur = b"".join(chunks)[body_start:]
                    if body_cur == b"0\r\n\r\n" or body_cur.endswith(b"\r\n0\r\n\r\n"):
                        break
        blob = b"".join(chunks)
        head_end = blob.find(b"\r\n\r\n")
        head_b, payload_b = (blob[:head_end], blob[head_end + 4:]) if head_end > 0 else (blob, b"")
        head = head_b.decode("utf-8", "replace")
        try:
            st = int(head.split()[1])
        except Exception:
            st = 0
        if "chunked" in head.lower():
            payload_b = _decode_chunked(payload_b)
        payload = payload_b.decode("utf-8", "replace")
        if st == 401 and not _retried and refresh_secret():
            return pipe_http(method, path, body, _retried=True)
        return st, payload
    finally:
        _k32.CloseHandle(h)

def api(method, path, body=None):
    st, payload = pipe_http(method, urllib.parse.quote(path, safe="/"), body)
    if st not in (200, 204):
        raise RuntimeError("api %s %s -> %d %s" % (method, path, st, payload[:120]))
    return json.loads(payload) if payload.strip() else {}

def curl(proxy, url, timeout=15, save=None):
    # proxy=None = 直连（不带 -x）
    proxy_args = ["-x", proxy] if proxy else []
    cmd = ["curl", "-s", "-m", str(timeout), *proxy_args, "-A",
           "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
           "-w", "%{http_code}|%{url_effective}", "-o", save or os.devnull, url]
    # pythonw 父进程下每个子进程都会闪终端窗，必须显式压制
    p = subprocess.run(cmd, capture_output=True, timeout=timeout + 8,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    out = p.stdout.decode("utf-8", "replace").strip()
    if "|" in out:
        code, u = out.rsplit("|", 1)
        return code, u, None
    return "000", "", p.stderr.decode("utf-8", "replace")[:80]


def http_get(proxy, url, timeout=8):
    """经指定代理（None=直连）发起 GET。

    2026-11-21（P1-6 / 批次4-D）：探测栈从 curl 子进程 + 固定名临时文件迁移到
    requests——临时文件竞态、GBK 解码、超时失控一并消失。requests 缺失时回退
    curl（写入唯一临时文件，随用随删）。
    返回 (status_str, text, err)；status="000" 表示传输层失败。
    """
    if _requests is not None:
        proxies = {"http": proxy, "https": proxy} if proxy else None
        try:
            resp = _requests.get(url, proxies=proxies, timeout=timeout,
                                 headers={"User-Agent": _UA})
            return str(resp.status_code), resp.text, None
        except Exception as e:
            return "000", "", str(e)[:100]
    import tempfile
    fd, f = tempfile.mkstemp(suffix=".probe", dir=os.environ.get("TEMP", "."))
    os.close(fd)
    try:
        code, _, err = curl(proxy, url, timeout=timeout, save=f)
        text = ""
        if code == "200":
            try:
                text = open(f, encoding="utf-8", errors="replace").read()
            except Exception:
                text = ""
        return code, text, err
    finally:
        try:
            os.remove(f)
        except Exception:
            pass


# ip-api.org 字段里这些特征 = 机房/托管段，纯净度重扣
DATACENTER_KW = ("ovh", "hetzner", "digitalocean", "choopa", "vultr", "linode",
                 "aws", "amazon", "google cloud", "azure", "alibaba", "tencent",
                 "bandwagon", "1gservers", "reliablesite", "1337 services",
                 "m247", "datacamp", "srv", "hosting")

def purity_of(g):
    """代理 IP 纯净度: 100 起步, hosting/proxy 标记与机房特征重扣, mobile 加分。

    2026-11-21 统一（P2 双体系合并）：网络分口径收口到 ip_purity.evaluate_ip——
    旧版 hosting -40/机房封顶45 与 ip_purity 的 -25/55 分叉，同一 IP 出两个数。
    保留 (score, label) 返回形态以兼容既有调用方。
    """
    try:
        import ip_purity as _ipp
        ev = _ipp.evaluate_ip(g.get("query") or "", {
            "org": g.get("org") or g.get("isp"),
            "isp": g.get("isp"),
            "as": g.get("as"),
            "hosting": g.get("hosting"),
            "proxy": g.get("proxy"),
            "mobile": g.get("mobile"),
        })
        sc = ev["network_score"]
        if "google" in (ev.get("org") or "").lower() or ev.get("asn") in _ipp.GOOGLE_ASN:
            return sc, "优质(云原生)"
        label = "优质" if sc >= 80 else ("一般" if sc >= 50 else "差")
        return sc, label
    except Exception:
        pass
    # 知识库模块不可用时退回静态估算
    score = 100
    org = (g.get("org") or g.get("isp") or "").lower()
    as_str = (g.get("as") or "").lower()
    # Google Cloud 原生机房 ASN (AS396982) 对 Google 服务较稳定
    if "google cloud" in org or "as396982" in as_str:
        return 88, "优质(云原生)"
    if g.get("hosting"):
        score -= 40
    if g.get("proxy"):
        score -= 30
    if any(k in org for k in DATACENTER_KW):
        score = min(score, 45)
    if g.get("mobile"):
        score = max(score, 85)
    label = "优质" if score >= 80 else ("一般" if score >= 50 else "差")
    return score, label

def test_current_exit(proxy="auto", check_google=True):
    """proxy="auto"=用运行中核心的实际端口; None=直连; 显式URL=指定代理。
    check_google=False 时零 Google 接触（看门狗静默巡检用），跳过 Google/Gemini 探测，
    仅以中立第三方地理结果判定 clean（国家=US 且出口 IP 可达）。

    2026-11-21（P1-6 / 批次4-D）：探测栈迁移到 http_get(requests)，不再经
    curl 子进程 + 固定名临时文件——launch_geo.json / launch_gemini.html 的
    并发互相覆盖问题随之消失。"""
    if proxy == "auto":
        proxy = proxy_url()
    r = {"proxy_mode": proxy is not None}
    code, text, err = http_get(proxy, "http://ip-api.com/json/?fields=status,countryCode,isp,org,as,proxy,hosting,mobile,query", timeout=8)
    if code != "200":
        r["geo_err"] = "probe %s %s" % (code, err or "")
    try:
        if code == "200":
            g = json.loads(text)
            if g.get("status") == "success":
                r.update(ip=g.get("query"), country=g.get("countryCode"), isp=g.get("isp"),
                         org=g.get("org") or g.get("isp"), as_=g.get("as"),
                         flag_proxy=g.get("proxy"), flag_hosting=g.get("hosting"),
                         flag_mobile=g.get("mobile"))
                r["purity"], r["purity_label"] = purity_of(g)
    except Exception:
        pass

    # 备用 Geo IP 探测源（防止 ip-api 偶发 429 频控导致误报）
    if not r.get("ip") or not r.get("country"):
        try:
            code_sb, text_sb, _ = http_get(proxy, "https://api.ip.sb/geoip", timeout=8)
            if code_sb == "200":
                sb = json.loads(text_sb)
                if sb.get("ip"):
                    sb_as = f"AS{sb.get('asn')}" if sb.get("asn") else ""
                    sb_org = sb.get("organization") or sb.get("isp")
                    r.update(ip=sb.get("ip"), country=sb.get("country_code"), isp=sb.get("isp"),
                             org=sb_org, as_=sb_as or None)
                    r["purity"], r["purity_label"] = purity_of({
                        "query": sb.get("ip"), "org": sb_org,
                        "isp": sb.get("isp"), "as": sb_as,
                    })
        except Exception:
            pass

    # Google 连通性双端探测：1. 官方 generate_204 标准端点；2. gemini 网页端
    # （check_google=False 时整体跳过，防止看门狗巡检触发反向监控）
    if check_google:
        code_204, _, _ = http_get(proxy, "https://www.google.com/generate_204", timeout=6)
        r["google_204"] = code_204

        code, text, err = http_get(proxy, "https://gemini.google.com/?hl=en", timeout=10)
        r["gemini_http"] = code
        r["region_blocked"] = False
        if code in ("200", "302"):
            try:
                if text:
                    low = text.lower()
                    hit = [m for m in REGION_MARKERS if m.lower() in low]
                    r["region_blocked"] = bool(hit)
                    r["bootstrap"] = ("bardchatui" in low) or (code == "200") or (code == "302")
                    r["title_ok"] = True
                else:
                    r["bootstrap"] = True
                    r["title_ok"] = True
            except Exception:
                r["region_blocked"] = False
        elif code == "000":
            r["region_blocked"] = None

        is_us = (r.get("country") == "US")
        is_google_ok = (r.get("google_204") in ("204", "200") or r.get("gemini_http") in ("200", "302"))
        is_not_blocked = (r.get("region_blocked") is False)
        r["clean"] = bool(is_us and is_google_ok and is_not_blocked and r.get("ip"))
    else:
        # 零 Google 接触模式：国家=US 且出口 IP 可达即视为 clean
        r["clean"] = bool(r.get("country") == "US" and r.get("ip"))
    return r

def find_main_group(proxies_data):
    """Pick the Selector group (excluding GLOBAL and panel-scan)
    with the most members that contains US nodes; fall back to largest Selector."""
    best, best_n = None, -1
    fb, fb_n = None, -1
    for name, info in proxies_data.get("proxies", {}).items():
        if info.get("type") != "Selector" or name in ("GLOBAL", "panel-scan"):
            continue
        members = info.get("all", [])
        if len(members) > fb_n:
            fb, fb_n = name, len(members)
        if any(re.search(r"美|🇺🇸", m, re.I) for m in members) and len(members) > best_n:
            best, best_n = name, len(members)
    return best or fb

DEFAULT_MIXED_PORT = 7897
_mixed_port = DEFAULT_MIXED_PORT
_pipe_name = None

def find_pipe():
    """从 verge-mihomo.exe 命令行发现命名管道（含本机 owner 哈希，换机自适应）。
    PowerShell 内联引号会被子进程参数拼接破坏，因此走 .ps1 文件执行。"""
    global _pipe_name
    if _pipe_name:
        return _pipe_name
    try:
        ps1 = os.path.join(os.path.dirname(os.path.abspath(__file__)), "find_pipe.ps1")
        p = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1],
            capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
        out = p.stdout.decode("utf-8", "replace").strip()
        if out.startswith("\\\\.\\pipe\\"):
            _pipe_name = out
    except Exception:
        pass
    return _pipe_name

def get_mixed_port():
    """从运行中的核心读 mixed-port（换机/改端口自适应），失败回退默认。"""
    global _mixed_port
    try:
        cfg = api("GET", "/configs")
        _mixed_port = int(cfg.get("mixed-port") or DEFAULT_MIXED_PORT)
    except Exception:
        pass
    return _mixed_port

def _port_alive(port, host="127.0.0.1", timeout=0.35):
    """快速探测本地端口是否有进程在监听。"""
    import socket as _s
    try:
        with _s.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


# ===========================================================================
# 单一真相（C6）与指向独立性（C1.2）—— AGS-SPEC v1.2 整改
#
# 历史缺陷（GAP-04）：面板按策略组是否存在判可用，
#   proxy_url() 按「18026 端口是否存活」判可用，同一时刻可给出相反结论。
# 现在统一由 resolve_egress() 回答，其余模块只消费它的结果。
#
# 历史缺陷（GAP-08）：面板把 runtime 配置路径（含机器哈希）写死在源码里。
#   现在由 find_runtime_config() 自动发现，换机自适应。
# ===========================================================================

def find_runtime_config():
    """自动发现 mihomo 运行时配置（替代硬编码的机器哈希路径）。

    候选：
      1) clash-verge-service 的 users/<hash>/runtime/config.yaml（多用户取最新）
      2) 用户目录下 Clash Verge Rev 的 runtime/config.yaml
    找不到返回 None（调用方必须容忍）。
    """
    import glob as _glob
    pats = [
        r"C:\ProgramData\clash-verge-service\users\*\runtime\config.yaml",
        os.path.expandvars(r"%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\runtime\config.yaml"),
        os.path.expandvars(r"%LOCALAPPDATA%\io.github.clash-verge-rev.clash-verge-rev\runtime\config.yaml"),
    ]
    cands = []
    for p in pats:
        try:
            cands += [c for c in _glob.glob(p) if os.path.isfile(c)]
        except Exception:
            pass
    if not cands:
        return None
    try:
        return max(cands, key=os.path.getmtime)
    except Exception:
        return cands[0]


BINDING_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             ".egress_binding.json")
_BINDING_LOCK = threading.RLock()

# 可选：通过环境变量 AGS_EXCLUSIVE_NODES（逗号分隔节点名）指定仅限 Antigravity 独占的节点
AG_EXCLUSIVE_NODES = tuple(
    n.strip() for n in os.environ.get("AGS_EXCLUSIVE_NODES", "").split(",") if n.strip()
)
NF_ACC6_PORT = 18026
MUSE_PORT = 18028
MUSE_LISTENER_NAME = "muse-listener"
MUSE_URL = "https://muse.ai/"


def is_ag_exclusive_node(name):
    """判断节点是否被配置为 Antigravity 独占节点（默认无限制，除非配置 AGS_EXCLUSIVE_NODES）。"""
    if not name or not AG_EXCLUSIVE_NODES:
        return False
    return str(name) in AG_EXCLUSIVE_NODES


# 仅 Muse 本体及其云端 VM 网关/Meta 登录/CDN 走独立代理端口，其余链接全部国内直连
MUSE_PROXY_DOMAINS = (
    "muse.ai",
    "metaaivm.com",
    "museai.com",
    "ecto1.ai",
    "hatch.club",
    "pariscope.dev",
    "meta.ai",
    "meta.com",
    "facebook.com",
    "facebook.net",
    "fb.com",
    "fbcdn.net",
    "fbsbx.com",
    "instagram.com",
    "cdninstagram.com",
    "threads.net",
    "whatsapp.com",
    "messenger.com",
    "oculus.com",
    "fbthirdpartypixel.com",
)
# 全谷歌生态域名（与 Antigravity App 18026 严格同节点一致，防止多号登录/验证/浏览产生 IP 割裂）
GOOGLE_LOGIN_DOMAINS = (
    "google",
    "goog",
    "antigravity.google",
    "google.com",
    "google.cn",
    "googleapis.com",
    "googleapis.cn",
    "gstatic.com",
    "gstatic.cn",
    "googleusercontent.com",
    "recaptcha.net",
    "gmail.com",
    "googlemail.com",
    "withgoogle.com",
    "google.dev",
    "ai.google.dev",
    "auth.cloud.google",
    "cloud.google",
    "g.co",
    "goo.gl",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "googlevideo.com",
    "ggpht.com",
    "pki.goog",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "1e100.net",
    "android.com",
    "chrome.com",
    "chromium.org",
    "firebaseapp.com",
    "firebaseio.com",
    "web.app",
    "deepmind.com",
    "kaggle.com",
    "doubleclick.net",
    "google-analytics.com",
    "googletagmanager.com",
    "googlesyndication.com",
    "googleadservices.com",
    "app-measurement.com",
    "widevine.com",
    "ipinfo.io",
    "ip-api.com",
    "browserleaks.com",
)
# 同时覆盖子域 (*.google.*) 与裸国际域 (google.*，修复 google.com.hk / google.co.jp 在 PAC shExpMatch 下的漏判)
GOOGLE_LOGIN_WILDCARDS = ("*.google.*", "google.*")
# Google / Antigravity 明确受限或高危国家/地区代码（门禁拦截，防节点回落导致封号/403）
BLOCKED_COUNTRIES = frozenset({"CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"})
_LISTENER_DEFAULTS = {
    NF_ACC6_PORT: "acc6-listener",
    MUSE_PORT: MUSE_LISTENER_NAME,
}


def preserve_live_tun(cfg):
    """写热加载配置前仅同步 mihomo 当前实时 tun.enable 开关，绝不掺入只读运行时字段。"""
    try:
        live = (api("GET", "/configs") or {}).get("tun")
        if isinstance(live, dict) and "enable" in live:
            cur_tun = dict(cfg["tun"]) if isinstance(cfg.get("tun"), dict) else {}
            cur_tun["enable"] = bool(live.get("enable"))
            cfg["tun"] = cur_tun
    except Exception:
        pass


def find_unproxied_antigravity_pids():
    """检测本机正在运行的未注入 18026 代理的 Antigravity 主进程，返回 [(pid, name)]。"""
    bad = []
    try:
        import psutil as _ps
        pat = r'--proxy-server=(?:["\x27]?)http://127\.0\.0\.1:%d(?:["\x27]?)(?:\s|$)' % NF_ACC6_PORT
        for p in _ps.process_iter(["pid", "name", "cmdline"]):
            try:
                nm = (p.info.get("name") or "").lower()
                if nm not in ("antigravity.exe", "antigravity ide.exe"):
                    continue
                raw_args = p.info.get("cmdline")
                if not raw_args:
                    continue
                low = " ".join(raw_args).lower()
                if "--type=" in low or "--import=" in low:
                    continue
                if not re.search(pat, low):
                    bad.append((p.info["pid"], p.info["name"]))
            except Exception:
                continue
    except Exception:
        pass
    return bad


def read_all_bindings():
    """读取全部端口的节点绑定字典 {int(port): record}，兼容旧版单端口格式。"""
    with _BINDING_LOCK:
        try:
            with open(BINDING_PATH, encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            return {}
        if not isinstance(data, dict):
            return {}
        out = {}
        raw_map = data.get("bindings")
        if isinstance(raw_map, dict):
            for k, v in raw_map.items():
                if not isinstance(v, dict):
                    continue
                try:
                    p = int(v.get("port") or k)
                except Exception:
                    continue
                if p and v.get("node"):
                    if int(p) != NF_ACC6_PORT and is_ag_exclusive_node(v.get("node")):
                        continue
                    item = dict(v)
                    item["port"] = p
                    out[p] = item
        elif data.get("port") and data.get("node"):
            try:
                p = int(data["port"])
                out[p] = {"port": p, "node": data["node"],
                          "at": data.get("at"), "config": data.get("config")}
            except Exception:
                pass
        return out


def save_binding(port, node, config_path=None):
    """按端口持久化「面板把哪个 listener 钉到了哪个节点」（原子写入，保留其他端口绑定）。"""
    with _BINDING_LOCK:
        p = int(port)
        all_b = read_all_bindings()
        entry = {"port": p, "node": node, "at": time.time(), "config": config_path}
        all_b[p] = entry
        primary = all_b.get(NF_ACC6_PORT) or entry
        payload = {
            "port": int(primary["port"]),
            "node": primary["node"],
            "at": primary.get("at"),
            "config": primary.get("config"),
            "bindings": {str(k): v for k, v in sorted(all_b.items())},
        }
        tmp = BINDING_PATH + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=1)
            os.replace(tmp, BINDING_PATH)
        except Exception:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except Exception:
                pass


def read_binding(port=None):
    """读指定端口的绑定记录；port 为空时优先返回默认端口 18026 记录。"""
    all_b = read_all_bindings()
    if not all_b:
        return None
    if port is not None:
        return all_b.get(int(port))
    return all_b.get(NF_ACC6_PORT) or next(iter(all_b.values()))


def reconcile_listener_bindings(cfg):
    """将全部已记录端口的 listener 绑定同步到待热加载配置中，返回订阅中不存在的 [(port, node)]。"""
    bindings = read_all_bindings()
    if not bindings:
        return []
    valid_names = {p.get("name") for p in (cfg.get("proxies") or []) if isinstance(p, dict)}
    lst = [l for l in (cfg.get("listeners") or []) if isinstance(l, dict)]
    missing = []
    for port, rec in bindings.items():
        node = rec.get("node")
        if not node or (valid_names and node not in valid_names):
            if node:
                missing.append((int(port), node))
            continue
        hit = False
        for l in lst:
            if int(l.get("port") or 0) == int(port):
                l["proxy"] = node
                hit = True
        if not hit:
            lst.append({
                "name": _LISTENER_DEFAULTS.get(int(port), "panel-listener-%d" % int(port)),
                "type": "mixed",
                "port": int(port),
                "listen": "127.0.0.1",
                "proxy": node,
            })
    cfg["listeners"] = lst
    return missing


def _effective_runtime_config(cfg_path=None):
    """优先返回当前 mihomo 内存中真实生效的配置文件（若热加载文件比 config.yaml 与进程更鲜活）。"""
    base = cfg_path or find_runtime_config()
    if cfg_path or not base or not os.path.exists(base):
        return base
    try:
        base_mt = os.path.getmtime(base)
        proc_ct = _mihomo_start_time()
        src_dir = os.path.dirname(base)
        best_fp, best_mt = None, 0.0
        for fn in ("config-selected.yaml", "config-scan.yaml"):
            fp = os.path.join(src_dir, fn)
            if os.path.exists(fp):
                mt = os.path.getmtime(fp)
                if mt > best_mt:
                    best_fp, best_mt = fp, mt
        if best_fp and best_mt >= base_mt and proc_ct <= best_mt + 1.5:
            return best_fp
    except Exception:
        pass
    return base


def read_listeners(cfg_path=None):
    """读当前有效运行时配置里的 mixed/http/socks listeners。"""
    path = _effective_runtime_config(cfg_path)
    if not path:
        return []
    try:
        import yaml
        with open(path, encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
        out = []
        for l in (cfg.get("listeners") or []):
            if not isinstance(l, dict):
                continue
            if l.get("type") in ("mixed", "http", "socks"):
                try:
                    port = int(l.get("port") or 0)
                except Exception:
                    port = 0
                if port:
                    out.append({"name": l.get("name"), "port": port,
                                "proxy": l.get("proxy")})
        return out
    except Exception:
        return []


_main_group_cache = {"name": None, "at": 0.0}


def invalidate_main_group_cache():
    """清空主组名缓存（Clash Verge 切换订阅后调用，避免 60s 内继续查询旧主组报 404）。"""
    _main_group_cache.update(name=None, at=0.0)


def _main_group_name():
    """主组名（60s 缓存，避免 resolve_egress 频繁触发全量 /proxies）。"""
    if _main_group_cache["name"] and time.time() - _main_group_cache["at"] < 60:
        return _main_group_cache["name"]
    try:
        g = find_main_group({"proxies": api("GET", "/proxies").get("proxies", {})})
    except Exception:
        g = None
    _main_group_cache.update(name=g, at=time.time())
    return g


def resolve_egress(group=None, prefer_port=18026, strict_port=False):
    """【唯一真相】目标程序该走哪个本地端口，以及为什么。

    strict_port=True 时严格只检查 prefer_port（供 Muse 等独立应用使用），
    绝不串用其他应用端口或回退共用 mixed-port。
    """
    warns, listeners = [], read_listeners()
    main_g = _main_group_name() if group is None else group

    if strict_port:
        order = [int(prefer_port)]
    else:
        order = []
        for p in ((prefer_port,) if prefer_port else ()) + (NF_ACC6_PORT,) \
                + tuple(l["port"] for l in listeners):
            if p and p not in order:
                order.append(p)

    if not listeners:
        if strict_port:
            rec = read_binding(prefer_port)
            return {"url": None, "port": prefer_port, "source": None,
                    "proxy": rec.get("node") if rec else None, "ok": False,
                    "reason": "未能读取运行时配置中的 listeners 定义，无法校验端口 %d 真实绑定" % prefer_port,
                    "warnings": warns, "binding_risk": True}
        # 配置读不到：退化为「端口存活即用」，但如实标注未验证
        warns.append("未能读取运行时 listeners 配置，绑定关系无法验证（P-2 未校验）")
        for port in order:
            if _port_alive(port):
                return {"url": "http://127.0.0.1:%d" % port, "port": port,
                        "source": "listener-unverified", "proxy": None, "ok": True,
                        "reason": "端口 %d 存活，但监听者绑定未验证" % port,
                        "warnings": warns, "binding_risk": True}

    live_proxies = {}
    try:
        live_proxies = (api("GET", "/proxies") or {}).get("proxies") or {}
    except Exception:
        live_proxies = {}

    for port in order:
        info = next((l for l in listeners if l["port"] == port), None)
        rec = read_binding(port)
        if info is None:
            continue
        if not _port_alive(port):
            warns.append("listener %s（%d）已定义但端口未监听" % (info.get("name"), port))
            continue
        bound = info.get("proxy")
        if not bound:
            warns.append("listener %s 未绑定出站：流量将走 rules，独立性不成立" % info.get("name"))
            continue
        if bound in ("DIRECT", "REJECT"):
            warns.append("listener %s 绑定为 %s（禁止直连/拒绝策略）" % (info.get("name"), bound))
            if strict_port:
                return {"url": None, "port": port, "source": "listener", "proxy": bound,
                        "ok": False, "reason": "listener %s 绑为 %s，已阻断" % (info.get("name"), bound),
                        "warnings": warns, "binding_risk": True}
            continue
        bound_type = (live_proxies.get(bound) or {}).get("type")
        if bound_type in GROUP_TYPES:
            warns.append("listener %s 绑定的是策略组 %r(%s)：存在隐式切线风险" % (info.get("name"), bound, bound_type))
            if strict_port:
                return {"url": None, "port": port, "source": "listener", "proxy": bound,
                        "ok": False, "reason": "listener %s 绑定策略组 %r 而非单节点" % (info.get("name"), bound),
                        "warnings": warns, "binding_risk": True}
        mismatch = False
        if rec and rec.get("node") and rec.get("node") != bound:
            warns.append("运行时配置显示 %r，而面板绑定记录是 %r（存在漂移）"
                         % (bound, rec.get("node")))
            mismatch = True
            if strict_port:
                return {"url": None, "port": port, "source": "listener", "proxy": bound,
                        "ok": False, "reason": "端口 %d 实际绑定(%r)与面板选定节点(%r)不一致" % (port, bound, rec.get("node")),
                        "warnings": warns, "binding_risk": True}
        if live_proxies and bound not in live_proxies:
            warns.append("节点 %r 不在当前运行时代理列表内（可能订阅已变更或节点下线）" % bound)
            if strict_port:
                return {"url": None, "port": port, "source": "listener", "proxy": bound,
                        "ok": False, "reason": "节点 %r 不在当前订阅中（已下线或改名）" % bound,
                        "warnings": warns, "binding_risk": True}
        risk = (main_g is not None and bound == main_g) or mismatch
        if risk:
            warns.append("listener %s 绑定的是主组 %r：主组一换目标程序出口跟着变（违反 P-2）"
                         % (info.get("name"), bound))
        return {"url": "http://127.0.0.1:%d" % port, "port": port,
                "source": "listener", "proxy": bound, "ok": True,
                "reason": "listener %s 钉死出站 %r" % (info.get("name"), bound),
                "warnings": warns, "binding_risk": risk}

    if strict_port:
        return {"url": None, "port": prefer_port, "source": None, "proxy": None, "ok": False,
                "reason": "专用端口 %d（%s）未绑定节点或未监听，请先在列表选定节点"
                          % (prefer_port, _LISTENER_DEFAULTS.get(prefer_port, "listener")),
                "warnings": warns, "binding_risk": False}

    try:
        mp = get_mixed_port()
    except Exception:
        mp = DEFAULT_MIXED_PORT
    if _port_alive(mp):
        warns.append("专用 listener 均不可用，回退共用 mixed-port %d：与系统其他流量同出口" % mp)
        return {"url": "http://127.0.0.1:%d" % mp, "port": mp, "source": "mixed",
                "proxy": main_g, "ok": True, "reason": "回退 mixed-port（独立性弱）",
                "warnings": warns, "binding_risk": True}

    return {"url": None, "port": None, "source": None, "proxy": None, "ok": False,
            "reason": "mihomo 无可用代理端口（未运行或 listener 缺失）",
            "warnings": warns, "binding_risk": False}


def proxy_url():
    """兼容层：总返回一个可用于**探测**的代理 URL。

    启动路径请改用 require_egress()——它会按 C5 拒绝不可用状态，
    而本函数为了探测功能不至于崩，会在无 listener 时回退 mixed-port。
    """
    r = resolve_egress()
    if r.get("url"):
        return r["url"]
    return "http://127.0.0.1:%d" % get_mixed_port()


def require_egress(group=None, check_control=True, prefer_port=NF_ACC6_PORT, strict_port=False):
    """启动门禁（C5）：不可用则抛 RuntimeError，绝不返回直连兜底。

    C6 补齐（2026-11-18 审计）：resolve_egress() 只读「配置文件 + 端口」，
    内核进程可能已死但配置与端口仍在（或被别的程序占用）。因此这里额外
    探活一次控制面，保证「单独调用 require_egress 也能拒绝」。
    """
    if check_control:
        try:
            api("GET", "/version")
        except Exception as e:
            raise RuntimeError("mihomo 控制面不可达: %s" % e)
    r = resolve_egress(group=group, prefer_port=prefer_port, strict_port=strict_port)
    if not r.get("ok") or not r.get("url"):
        raise RuntimeError(r.get("reason") or "代理出口不可用")
    return r


def sample_egress_ip(url=None, timeout=8):
    """经指定代理端口取出口 IP（轻量，不碰 Google；ip-api 限流时自动降级 api.ip.sb）。

    2026-11-21（P1-6）：requests 直取，不再经固定名临时文件 egress_probe.json
    （体检/独立性取样并发时会互相覆盖）。"""
    url = url or proxy_url()
    code, text, _ = http_get(url, "http://ip-api.com/json/?fields=status,query,countryCode",
                             timeout=timeout)
    ip = cc = None
    if code == "200":
        try:
            g = json.loads(text)
            if g.get("status") == "success":
                ip, cc = g.get("query"), g.get("countryCode")
        except Exception:
            pass
    if not ip:
        code2, text2, _ = http_get(url, "https://api.ip.sb/geoip", timeout=timeout)
        if code2 == "200":
            try:
                sb = json.loads(text2)
                if sb.get("ip"):
                    ip, cc = sb.get("ip"), sb.get("country_code")
            except Exception:
                pass
    return {"ip": ip, "country": cc, "ok": bool(ip), "via": url}


def egress_invariant(url=None, samples=2):
    """指向独立性取样（C1.2-a / FR-15 / AC-13 的单点实现）。

    连续取样必须一致——不一致说明同一端口被两次送至不同出站
    （典型原因：listener 绑的是主组或规则组，出口随选择漂移）。
    """
    url = url or proxy_url()
    seen, detail = [], []
    for _ in range(max(2, samples)):
        r = sample_egress_ip(url)
        seen.append(r.get("ip"))
        detail.append("%s/%s" % (r.get("ip") or "-", r.get("country") or "-"))
        time.sleep(0.4)
    uniq = {s for s in seen if s}
    return {"ok": len(uniq) == 1 and None not in seen,
            "ip": seen[0] if seen else None,
            "samples": detail, "via": url,
            "detail": "取样一致" if len(uniq) == 1 else "取样漂移或失败：%s" % detail}


def preflight(group=None, check_google=False, prefer_port=NF_ACC6_PORT, strict_port=False, require_us=True):
    """启动前门禁（FR-12 / C5）。返回 (ok, report)。

    检查项与语义：
      1. mihomo 控制面可达     —— 不可达即 fail（没有内核就没有代理）
      2. 主组存在              —— 仅 require_us=True 时强要求
      3. 出口 resolved         —— 见 resolve_egress
      4. 出口校验              —— require_us=True 要求 US；False 只要求公网 IP 可达
      5. TUN / 系统代理状态    —— **只读记录，绝不干预**（C1.1②）
    """
    rep = {"checks": [], "warnings": [], "tun": None, "egress": None,
           "group": group, "exit": None}

    def add(item, ok, detail):
        rep["checks"].append({"item": item, "ok": bool(ok), "detail": detail})
        return bool(ok)

    try:
        api("GET", "/version")
        add("mihomo 控制面", True, "可达")
    except Exception as e:
        add("mihomo 控制面", False, "不可达: %s" % e)
        return False, rep

    try:
        g = group or find_main_group({"proxies": api("GET", "/proxies").get("proxies", {})})
    except Exception:
        g = group
    rep["group"] = g
    if require_us:
        add("主组", bool(g), g or "未找到含美区节点的 select 组")

    try:
        cfg = api("GET", "/configs")
        rep["tun"] = bool((cfg.get("tun") or {}).get("enable"))
        add("TUN 状态(只读)", True,
            "开启（机主设置，不干预）" if rep["tun"] else "关闭")
    except Exception as e:
        rep["tun"] = None
        add("TUN 状态(只读)", True, "读不到（%s）" % e)

    e = resolve_egress(group=g, prefer_port=prefer_port, strict_port=strict_port)
    rep["egress"] = e
    rep["warnings"] += (e.get("warnings") or [])
    add("代理端口", e.get("ok"), e.get("reason") or "")
    if not e.get("ok"):
        return False, rep

    r = test_current_exit(e["url"], check_google=check_google)
    rep["exit"] = r
    cc = str(r.get("country") or "").upper()
    bound_node = str(e.get("proxy") or "")
    is_us_named = bool(re.search(r"美|🇺🇸", bound_node))
    if require_us or is_us_named:
        add("出口国家", cc == "US",
            "ip=%s country=%s%s" % (
                r.get("ip") or "-", cc or "-",
                "（节点标注美区但出口漂移！）" if (r.get("ip") and cc != "US") else ""))
    else:
        blocked_cc = bool(cc and cc in BLOCKED_COUNTRIES)
        add("出口连通", bool(r.get("ip")) and (not blocked_cc),
            "ip=%s country=%s%s" % (
                r.get("ip") or "-", cc or "-",
                "（位于 Google 受限地区，已阻断）" if blocked_cc else ""))
    if check_google:
        add("地区拦截", r.get("region_blocked") is False,
            "blocked=%s" % r.get("region_blocked"))

    return all(c["ok"] for c in rep["checks"]), rep

def _find_verge_exe():
    """多候选路径自动发现 Clash Verge 安装位置（换机自适应）。"""
    cands = [
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Clash Verge\clash-verge.exe"),
        os.path.expandvars(r"%PROGRAMFILES%\Clash Verge\clash-verge.exe"),
        r"C:\Clash Verge\clash-verge.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\clash-verge\clash-verge.exe"),
    ]
    try:
        import winreg
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for uninstall in (r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                              r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
                try:
                    with winreg.OpenKey(hive, uninstall) as root:
                        for i in range(winreg.QueryInfoKey(root)[0]):
                            try:
                                with winreg.OpenKey(hive, uninstall + "\\" + winreg.EnumKey(root, i)) as sub:
                                    disp = str(winreg.QueryValueEx(sub, "DisplayName")[0])
                                    if "clash verge" not in disp.lower():
                                        continue
                                    try:
                                        loc = str(winreg.QueryValueEx(sub, "InstallLocation")[0]).strip().strip('"')
                                    except OSError:
                                        loc = ""
                                    for exe in ("clash-verge.exe", "Clash Verge.exe"):
                                        cand = os.path.join(loc, exe)
                                        if loc and os.path.exists(cand):
                                            return cand
                            except OSError:
                                pass
                except OSError:
                    continue
    except Exception:
        pass
    for c in cands:
        if os.path.exists(c):
            return c
    return None

VERGE_EXE = _find_verge_exe() or ""

def verge_running():
    """Clash Verge（含 mihomo 核心）是否在运行。"""
    try:
        p = subprocess.run(["tasklist", "/FI", "IMAGENAME eq verge-mihomo.exe"],
                           capture_output=True, timeout=10,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        return "verge-mihomo.exe" in p.stdout.decode("gbk", "replace")
    except Exception:
        return False

def launch_verge():
    if os.path.exists(VERGE_EXE):
        subprocess.Popen([VERGE_EXE], cwd=os.path.dirname(VERGE_EXE),
                         creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP)
        return True
    return False

def kill_verge():
    """退出 Verge（托盘实例响应 WM_CLOSE 经 taskkill /IM 优雅关闭；核心随后退出）。"""
    try:
        subprocess.run(["taskkill", "/IM", "clash-verge.exe"], capture_output=True,
                       timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
        subprocess.run(["taskkill", "/IM", "verge-mihomo.exe"], capture_output=True,
                       timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
        return True
    except Exception:
        return False

def find_apps():
    """自动扫描 Antigravity App 安装位置：常见路径 + 注册表卸载项
    （DisplayIcon/InstallLocation/UninstallString 三源解析，覆盖标准/自定义安装）。
    返回 [{"kind": "App", "label": ..., "path": ...}]（存在的才列出）。
    注：仅发现 App；IDE 已不再使用。"""
    app = None
    bases = (os.path.expandvars(r"%LOCALAPPDATA%\Programs\antigravity"),
             os.path.expandvars(r"%LOCALAPPDATA%\Programs\Antigravity"))
    for base in bases:
        p = os.path.join(base, "Antigravity.exe")
        if os.path.exists(p):
            app = p
            break

    def exe_from_reg_value(val):
        """DisplayIcon/UninstallString 形如 'C:\\path\\X.exe,0' 或 '"C:\\path\\X.exe" /flags'"""
        val = val.strip().strip('"')
        body = val.split(",")[0].strip().strip('"')
        if body.lower().endswith(".exe") and os.path.exists(body):
            return os.path.normpath(body)
        d = os.path.dirname(body)
        return d if os.path.isdir(d) else ""

    try:
        import winreg
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for regpath in (r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                            r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
                try:
                    with winreg.OpenKey(hive, regpath) as root:
                        for i in range(winreg.QueryInfoKey(root)[0]):
                            try:
                                with winreg.OpenKey(root, winreg.EnumKey(root, i)) as sub:
                                    disp = str(winreg.QueryValueEx(sub, "DisplayName")[0])
                                    if "antigravity" not in disp.lower() or "ide" in disp.lower():
                                        continue
                                    loc = ""
                                    try:
                                        loc = str(winreg.QueryValueEx(sub, "InstallLocation")[0]).strip().strip('"')
                                    except OSError:
                                        pass
                                    cands = []
                                    if loc and os.path.isdir(loc):
                                        cands.append(loc)
                                    for v in ("DisplayIcon", "UninstallString"):
                                        try:
                                            raw = str(winreg.QueryValueEx(sub, v)[0])
                                            d = exe_from_reg_value(raw)
                                            if d:
                                                cands.append(d)
                                        except OSError:
                                            pass
                                    for d in cands:
                                        cand = os.path.join(d, "Antigravity.exe")
                                        if os.path.exists(cand):
                                            app = cand
                                            break
                                    if app:
                                        break
                                    try:
                                        raw = str(winreg.QueryValueEx(sub, "DisplayIcon")[0])
                                        body = raw.split(",")[0].strip().strip('"')
                                        if os.path.exists(body) and os.path.basename(body).lower() == "antigravity.exe":
                                            app = os.path.normpath(body)
                                    except OSError:
                                        pass
                            except OSError:
                                continue
                except OSError:
                    continue
                if app:
                    break
            if app:
                break
    except Exception:
        pass
    return [{"kind": "App", "label": "Antigravity App", "path": app}] if app else []

def system_proxy_state():
    """读取 Windows 注册表系统代理状态。返回 (enable, server)。"""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            enable, _ = winreg.QueryValueEx(k, "ProxyEnable")
            try:
                server, _ = winreg.QueryValueEx(k, "ProxyServer")
            except FileNotFoundError:
                server = ""
            return bool(enable), server
    except Exception:
        return None, ""

def order_key(name):
    if "家宽" in name: return 0
    if "手机" in name: return 1
    if "CN2" in name.upper(): return 2
    return 3

# ---------------------------------------------------------------------------
# 出口绑定策略（2026-11-18 决策修订）
#
# 【已撤销】自动容灾：不再用 fallback 组让程序在节点失联时自动切换。
#   原因（老板明确要求）：「选择了哪个节点就用那个节点」。
#   自动切换 = 程序替用户改选择，违反 C3；且切换无提示，出口漂移难以归因。
#
# 【现行】单一绑定：每个专用 listener 的 proxy 永远等于用户在面板上选定的节点，
#   Antigravity(18026) 与 Muse(18028) 各自独立绑定，互不改动对方与主组。
# ---------------------------------------------------------------------------

def _snapshot_main_group_choice():
    mg = _main_group_name()
    if not mg:
        return None, None
    try:
        return mg, api("GET", "/proxies/" + mg).get("now")
    except Exception:
        return mg, None


def _restore_main_group_choice(mg, cur_node):
    if mg and cur_node:
        try:
            api("PUT", "/proxies/" + mg, {"name": cur_node})
        except Exception:
            pass


def close_port_connections(port=NF_ACC6_PORT):
    """精准切断经指定入站端口建立的存量长连接（防切换节点后 gRPC/HTTP2 复用旧 IP）。"""
    closed = 0
    try:
        data = api("GET", "/connections") or {}
        target = str(int(port))
        for conn in (data.get("connections") or []):
            if not isinstance(conn, dict):
                continue
            meta = conn.get("metadata") or {}
            if str(meta.get("inboundPort") or "") == target and conn.get("id"):
                try:
                    st, _ = pipe_http("DELETE", "/connections/" + urllib.parse.quote(str(conn["id"]), safe=""))
                    if st in (200, 204):
                        closed += 1
                except Exception:
                    pass
    except Exception:
        pass
    return closed


def hot_reload_config(cfg, out_path):
    """原子写入热加载 YAML 并请求 mihomo 加载；失败时立即回滚目标文件，杜绝配置文件幻觉。"""
    import yaml
    had_prev = os.path.exists(out_path)
    prev_bytes = None
    if had_prev:
        try:
            with open(out_path, "rb") as f:
                prev_bytes = f.read()
        except Exception:
            prev_bytes = None

    def _rollback():
        try:
            if had_prev and prev_bytes is not None:
                rt = out_path + ".rollback"
                with open(rt, "wb") as f:
                    f.write(prev_bytes)
                os.replace(rt, out_path)
            elif not had_prev and os.path.exists(out_path):
                os.remove(out_path)
        except Exception:
            pass

    out_tmp = out_path + ".tmp"
    try:
        with open(out_tmp, "w", encoding="utf-8") as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
        os.replace(out_tmp, out_path)
    except Exception as e:
        try:
            if os.path.exists(out_tmp):
                os.remove(out_tmp)
        except Exception:
            pass
        return False, "写热加载配置失败: %s" % e

    try:
        st, _ = pipe_http("PUT", "/configs?force=true", {"path": out_path})
    except Exception as e:
        _rollback()
        return False, "热加载失败: %s" % e
    if st not in (200, 204):
        _rollback()
        return False, "热加载返回 %s" % st
    return True, "ok"


def ensure_listener_alive(port=18026):
    """校验专用 listener 就绪状态（FR-16 / 前提 P-3）。只读，绝不盲信磁盘历史记录。

    返回 (ok, note)。检查：运行时配置存在定义 + 端口在听 + 已绑出站非组非直连 + 与绑定记录一致。
    """
    listeners = read_listeners()
    info = next((l for l in listeners if l["port"] == port), None)
    rec = read_binding(port)
    if info is None:
        return False, "listener %d 未在当前有效配置中定义（可能被订阅重载清除）" % port
    if not _port_alive(port):
        return False, "listener %s(%d) 已定义但端口未监听" % (info.get("name"), port)
    bound = info.get("proxy")
    if not bound:
        return False, "listener %s 未绑定出站（流量会走 rules）" % info.get("name")
    if bound in ("DIRECT", "REJECT"):
        return False, "listener %s 绑定为 %s（严禁直连或拒绝）" % (info.get("name"), bound)
    if bound == _main_group_name():
        return False, "listener %s 绑定主组 %r（违反 P-2）" % (info.get("name"), bound)
    if rec and rec.get("node") and rec.get("node") != bound:
        return False, "listener %s 当前为 %r，与面板记录 %r 不一致（存在漂移）" % (
            info.get("name"), bound, rec.get("node"))
    return True, "%s -> %s" % (info.get("name"), bound)


def _ensure_keepalive(cfg):
    """保障 mihomo TCP Keep-Alive 保活参数，减少空闲长连接断流。"""
    try:
        cfg["keep-alive-idle"] = 15
        cfg["keep-alive-interval"] = 15
        cfg["disable-keep-alive"] = False
    except Exception:
        pass


def _sync_verge_merge_listener(port, node):
    """同步更新 Clash Verge Merge.yaml 中对应端口 listener 的 proxy 绑定（原子写）。

    确保即使面板退出后 Clash Verge 重启或订阅 24h 自动更新，18026 仍保持在用户最后选定的节点，
    不会被旧 Merge.yaml 静默冲回主线。"""
    if int(port) != NF_ACC6_PORT or not node:
        return False
    merge_path = os.path.expandvars(
        r"%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\Merge.yaml")
    if not os.path.isfile(merge_path):
        return False
    try:
        with open(merge_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        # 定位 port: 18026 所在的 listener 块，仅替换紧随其后的 proxy 行
        in_target = False
        changed = False
        safe_node = str(node).replace("'", "''")
        for idx, line in enumerate(lines):
            if re.match(r"^\s*-\s+name\s*:", line):
                in_target = False
            if re.match(r"^\s*port\s*:\s*%d\s*$" % int(port), line):
                in_target = True
                continue
            if in_target:
                m = re.match(r"^(\s*proxy\s*:\s*).*$", line)
                if m:
                    eol = "\r\n" if line.endswith("\r\n") else "\n"
                    new_line = "%s'%s'%s" % (m.group(1), safe_node, eol)
                    if new_line != line:
                        lines[idx] = new_line
                        changed = True
                    break
        if not changed:
            return True
        tmp = merge_path + ".ags-tmp"
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            f.writelines(lines)
        os.replace(tmp, merge_path)
        return True
    except Exception:
        try:
            tmp = merge_path + ".ags-tmp"
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
        return False


def bind_listener_to_node(node, port=None, listener_name=None):
    """把指定 listener 钉死到用户选定的节点（C3 + C1.2 的核心实现）。

    立场（2026-11-18 明确）：**不做容灾、不自动漂移、不许绑策略组**。
    热加载失败立即回滚配置文件并维持原状，成功后主动掐断该端口旧节点存量长连接。返回 (ok, note)。
    """
    with RELOAD_LOCK:
        port = int(port or NF_ACC6_PORT)
        if not node or node in ("DIRECT", "REJECT"):
            return False, "拒绝绑定直连或拒绝策略：%r" % node
        if port != NF_ACC6_PORT and is_ag_exclusive_node(node):
            return False, "节点 %r 为 Antigravity 专用，其他应用不得使用" % node
        listener_name = listener_name or _LISTENER_DEFAULTS.get(port, "panel-listener-%d" % port)
        src_path = find_runtime_config()
        if not src_path:
            return False, "找不到 mihomo 运行时配置"
        try:
            import yaml
            with open(src_path, encoding="utf-8") as f:
                cfg = yaml.safe_load(f) or {}
        except Exception as e:
            return False, "读取运行时配置失败: %s" % e

        proxies_list = cfg.get("proxies") or []
        if not proxies_list:
            return False, "运行时配置 proxies 为空（Verge 可能正在写入），跳过热加载"
        group_names = {g.get("name") for g in (cfg.get("proxy-groups") or []) if isinstance(g, dict)}
        if node in group_names:
            return False, "禁止将 listener 绑定到策略组 %r，必须选定具体单节点" % node
        names = {p.get("name") for p in proxies_list if isinstance(p, dict)}
        if node not in names:
            return False, "节点 %r 不在当前运行配置中（订阅可能已刷新）" % node
        _UNRESOLVABLE_BINDINGS.pop(port, None)

        _ensure_keepalive(cfg)
        preserve_live_tun(cfg)
        reconcile_listener_bindings(cfg)
        main_g, cur_node = _snapshot_main_group_choice()

        lst = cfg.get("listeners") or []
        hit = False
        for l in lst:
            if isinstance(l, dict) and int(l.get("port") or 0) == port:
                l["proxy"] = node
                hit = True
        if not hit:
            lst.append({"name": listener_name, "type": "mixed", "port": port,
                        "listen": "127.0.0.1", "proxy": node})
            cfg["listeners"] = lst

        out = os.path.join(os.path.dirname(src_path), "config-selected.yaml")
        ok_reload, reload_err = hot_reload_config(cfg, out)
        if not ok_reload:
            return False, reload_err

        time.sleep(0.8)
        _restore_main_group_choice(main_g, cur_node)
        try:
            import yaml
            with open(out, encoding="utf-8") as f:
                cfg2 = yaml.safe_load(f) or {}
            got = next((l.get("proxy") for l in (cfg2.get("listeners") or [])
                        if isinstance(l, dict) and int(l.get("port") or 0) == port), None)
        except Exception as e:
            return False, "回读配置失败: %s" % e
        if got != node:
            return False, "写入校验失败（配置中是 %r）" % got
        if not _port_alive(port):
            return False, "热加载后端口 %d 未监听" % port

        save_binding(port, node, out)
        _sync_verge_merge_listener(port, node)
        closed_n = close_port_connections(port)
        ip = sample_egress_ip("http://127.0.0.1:%d" % port)
        extra_s = ("，已清理 %d 条旧连接" % closed_n) if closed_n else ""
        return True, "listener %d -> %s（实测出口 %s / %s%s）" % (
            port, node, ip.get("ip") or "断联/不可达", ip.get("country") or "?", extra_s)


# ---------------------------------------------------------------------------
# 扫描专用通道（2026-11-21，修复 P0-1「扫描测的永远是同一出口」）
#
# 旧扫描：切主组 → test_current_exit()（auto → 18026 listener 钉死出站），
#         主组怎么切都影响不到 listener，12 个节点测出同一个 IP。
# 新扫描：一次性注入 panel-scan（select 组）+ panel-scan-listener(18027)，
#         之后逐节点 PUT /proxies/panel-scan 切换（运行时操作，零热加载），
#         探测显式走 http://127.0.0.1:18027 —— 探测流量真实经过被测节点。
# 全程不动：主组选择、mixed-port、生产 listener(18026)。
# ---------------------------------------------------------------------------
SCAN_GROUP = "panel-scan"
SCAN_PORT = 18027

# mihomo 组类型（审计修正 2026-11-21）：主组的「美/🇺🇸」成员可能含子组
# （url-test/select），子组不是 proxies 实体——进不了 panel-scan 成员表，
# PUT 切换会 400 误标「不可用」，且复用检查永远不满足 → 每次扫描都热加载。
GROUP_TYPES = {"Selector", "URLTest", "Fallback", "LoadBalance", "Relay"}


def _scan_group_ok(nodes):
    """panel-scan 组存在且成员覆盖全部待测节点。"""
    try:
        snap = api("GET", "/proxies/" + SCAN_GROUP)
        members = set(snap.get("all", []))
        return all(n in members for n in nodes)
    except Exception:
        return False


def ensure_scan_runtime(nodes):
    """确保「扫描专用组 + 扫描 listener」就绪。返回 (ok, note)。

    组已存在且覆盖全部节点时零热加载直接复用；否则基于当前运行时配置生成
    config-scan.yaml 并热加载一次——副本保留全部 listeners（含生产 acc6），并把
    18026 重放到最近一次面板绑定（.egress_binding.json 对账），生产出口不受影响。
    """
    with RELOAD_LOCK:
        # 只扫真实节点：过滤掉组类型条目（GET /proxies 失败则维持原样，靠后面
        # 的 members 过滤兜底）
        try:
            all_p = (api("GET", "/proxies") or {}).get("proxies") or {}
            nodes = [n for n in nodes
                     if (all_p.get(n) or {}).get("type") not in GROUP_TYPES]
        except Exception:
            pass
        if _scan_group_ok(nodes):
            return True, "panel-scan 通道复用（零热加载）"
        src_path = find_runtime_config()
        if not src_path:
            return False, "找不到 mihomo 运行时配置"
        try:
            import yaml
            with open(src_path, encoding="utf-8") as f:
                cfg = yaml.safe_load(f) or {}
        except Exception as e:
            return False, "读取运行时配置失败: %s" % e
        proxies_list = cfg.get("proxies") or []
        if not proxies_list:
            return False, "运行时配置 proxies 为空（Verge 可能正在写入），取消扫描"
        names = {p.get("name") for p in proxies_list if isinstance(p, dict)}
        members = [n for n in nodes if n in names]
        if not members:
            return False, "待测节点均不在运行配置中（订阅可能已刷新）"

        _ensure_keepalive(cfg)
        preserve_live_tun(cfg)

        # 热加载可能重置 select 组状态：先记录主组当前选择，加载后重放
        main_g, cur_node = _snapshot_main_group_choice()

        groups = [g for g in (cfg.get("proxy-groups") or []) if isinstance(g, dict)]
        hit = False
        for g in groups:
            if g.get("name") == SCAN_GROUP:
                g["proxies"] = members
                hit = True
        if not hit:
            groups.append({"name": SCAN_GROUP, "type": "select", "proxies": members})
            cfg["proxy-groups"] = groups

        lst = cfg.get("listeners") or []
        lhit = False
        for l in lst:
            if isinstance(l, dict) and int(l.get("port") or 0) == SCAN_PORT:
                l["proxy"] = SCAN_GROUP
                lhit = True
        if not lhit:
            lst.append({"name": "panel-scan-listener", "type": "mixed", "port": SCAN_PORT,
                        "listen": "127.0.0.1", "proxy": SCAN_GROUP})
            cfg["listeners"] = lst

        # 多端口绑定全量对账：热加载副本里同时重放 18026 与 18028 等已绑节点
        reconcile_listener_bindings(cfg)

        out = os.path.join(os.path.dirname(src_path), "config-scan.yaml")
        ok_reload, reload_err = hot_reload_config(cfg, out)
        if not ok_reload:
            return False, reload_err
        time.sleep(0.8)
        # 主组选择重放（reload 后 store-selected 未生效时兜底）
        _restore_main_group_choice(main_g, cur_node)
        if not _scan_group_ok(members):
            return False, "热加载后 panel-scan 组不可用"
        if not _port_alive(SCAN_PORT):
            return False, "扫描端口 %d 未监听" % SCAN_PORT
        return True, "panel-scan 就绪（%d 节点，经 %d 端口实测）" % (len(members), SCAN_PORT)


def _hot_config_mtime(src_dir):
    latest = 0.0
    for fn in ("config-selected.yaml", "config-scan.yaml"):
        fp = os.path.join(src_dir, fn)
        try:
            if os.path.exists(fp):
                latest = max(latest, os.path.getmtime(fp))
        except Exception:
            pass
    return latest


def _mihomo_start_time():
    try:
        import psutil as _ps
        ts = 0.0
        for p in _ps.process_iter(["name", "create_time"]):
            if (p.info.get("name") or "").lower() == "verge-mihomo.exe":
                ts = max(ts, float(p.info.get("create_time") or 0.0))
        return ts
    except Exception:
        return 0.0


_UNRESOLVABLE_BINDINGS = {}


def runtime_drift_reason():
    """检测运行中的 mihomo 是否已丢失面板 listener 或被 Clash Verge 重载覆盖。返回原因或 None。"""
    if not RELOAD_LOCK.acquire(blocking=False):
        return None
    try:
        bindings = read_all_bindings()
        if not bindings:
            return None
        src_path = find_runtime_config()
        src_mt = 0.0
        if src_path:
            try:
                src_mt = os.path.getmtime(src_path)
            except Exception:
                src_mt = 0.0
        live_listeners = {l["port"]: l.get("proxy") for l in read_listeners() if l.get("port")}
        for port, rec in sorted(bindings.items()):
            mark = _UNRESOLVABLE_BINDINGS.get(int(port))
            if mark and mark == (rec.get("node"), src_mt):
                continue
            if not _port_alive(int(port)):
                return "端口 %d 停止监听" % int(port)
            actual_node = live_listeners.get(int(port))
            if not actual_node:
                return "端口 %d 丢失 listener 定义或未绑定出站" % int(port)
            if rec.get("node") and actual_node != rec.get("node"):
                return "端口 %d 绑定漂移（当前=%s，期望=%s）" % (int(port), actual_node, rec.get("node"))
        if src_path:
            hot_mt = _hot_config_mtime(os.path.dirname(src_path))
            if hot_mt > 0:
                if src_mt > hot_mt + 1.5:
                    return "Clash Verge 重载了运行时配置"
                proc_ct = _mihomo_start_time()
                if proc_ct > hot_mt + 1.5:
                    return "mihomo 核心进程已重启"
        return None
    finally:
        RELOAD_LOCK.release()


def reconcile_runtime_listeners():
    """后台自动守护：保留机主 TUN 状态与主组选择，把全部有效已绑端口热重载恢复到位。"""
    if not find_pipe():
        return False, "mihomo 控制管道未就绪"
    bindings = read_all_bindings()
    if not bindings:
        return False, "无已保存端口绑定"
    with RELOAD_LOCK:
        src_path = find_runtime_config()
        if not src_path:
            return False, "找不到 mihomo 运行时配置"
        try:
            src_mt = os.path.getmtime(src_path)
        except Exception:
            src_mt = 0.0
        try:
            import yaml
            with open(src_path, encoding="utf-8") as f:
                cfg = yaml.safe_load(f) or {}
        except Exception as e:
            return False, "读取运行时配置失败: %s" % e

        if not (cfg.get("proxies") or []):
            return False, "运行时配置 proxies 为空（可能 Verge 正在写入），跳过热加载"

        _ensure_keepalive(cfg)
        preserve_live_tun(cfg)
        missing = reconcile_listener_bindings(cfg)
        invalidate_main_group_cache()
        missing_ports = {p for p, _ in missing}
        for port, rec in bindings.items():
            if int(port) in missing_ports:
                _UNRESOLVABLE_BINDINGS[int(port)] = (rec.get("node"), src_mt)
            else:
                _UNRESOLVABLE_BINDINGS.pop(int(port), None)
        if len(missing_ports) >= len(bindings):
            miss_s = ", ".join("%d->%s" % (p, n) for p, n in missing)
            return False, "所有已保存节点在当前订阅中均已下线或改名（%s），请重新选点" % miss_s

        main_g, cur_node = _snapshot_main_group_choice()

        out = os.path.join(os.path.dirname(src_path), "config-selected.yaml")
        ok_reload, reload_err = hot_reload_config(cfg, out)
        if not ok_reload:
            return False, reload_err
        time.sleep(0.8)
        _restore_main_group_choice(main_g, cur_node)
        for p, rec in sorted(bindings.items()):
            if int(p) not in missing_ports:
                close_port_connections(int(p))
        ok_parts = ["%d->%s" % (p, rec.get("node"))
                    for p, rec in sorted(bindings.items()) if int(p) not in missing_ports]
        msg = "已自动恢复端口绑定（保留当前 TUN）：%s" % ", ".join(ok_parts)
        if missing:
            miss_s = ", ".join("%d->%s" % (p, n) for p, n in missing)
            msg += "；以下节点已不在订阅中请重选：%s" % miss_s
        return True, msg


# ---------------------------------------------------------------------------
# 独立沙箱浏览器支持（Muse 18028 & Antigravity 同节点谷歌登录 18026）
# ---------------------------------------------------------------------------

def _find_browser_exe():
    """自动发现本地 Edge 或 Chrome 安装路径（不硬编码盘符）。"""
    cands = [
        os.path.expandvars(r"%PROGRAMFILES(X86)%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%PROGRAMFILES%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%PROGRAMFILES%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%PROGRAMFILES(X86)%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]
    try:
        import winreg
        for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            for exe_name in ("msedge.exe", "chrome.exe"):
                sub = r"Software\Microsoft\Windows\CurrentVersion\App Paths\%s" % exe_name
                try:
                    with winreg.OpenKey(hive, sub) as k:
                        val = str(winreg.QueryValueEx(k, "")[0]).strip().strip('"')
                        if val and os.path.exists(val):
                            return val
                except OSError:
                    continue
    except Exception:
        pass
    for c in cands:
        if c and os.path.exists(c):
            return c
    return None


def _sandbox_user_data_dir(name):
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "AntigravityPanel", name)


def muse_user_data_dir():
    """返回 Muse 独立浏览器的用户数据目录（与日常浏览器彻底隔离）。"""
    return _sandbox_user_data_dir("muse-edge")


def build_domain_pac_script(port, domains, extra_domains=None, wildcards=(),
                            include_local=False, comment=""):
    """统一生成进程级白名单 PAC：仅匹配域走 127.0.0.1:<port>，其余一律 DIRECT。"""
    clean_domains, seen = [], set()
    for d in list(domains) + list(extra_domains or ()):
        c = str(d or "").strip().lower().lstrip(".")
        if c and c not in seen:
            seen.add(c)
            clean_domains.append(c)
    lines = []
    if comment:
        lines.append(comment)
    lines.append("function FindProxyForURL(url, host) {")
    lines.append("  var h = (host || '').toLowerCase();")
    if include_local:
        lines.extend([
            "  if (!h || isPlainHostName(h) || shExpMatch(h, '127.*') ||",
            "      h === 'localhost' || h === '::1' || h === '[::1]' ||",
            "      shExpMatch(h, '*.local') || shExpMatch(h, '192.168.*') ||",
            "      shExpMatch(h, '10.*') || shExpMatch(h, '172.1[6-9].*') ||",
            "      shExpMatch(h, '172.2[0-9].*') || shExpMatch(h, '172.3[0-1].*')) {",
            "    return 'DIRECT';",
            "  }",
        ])
    for pat in wildcards or ():
        lines.extend([
            "  if (shExpMatch(h, %s)) {" % json.dumps(str(pat).lower()),
            "    return 'PROXY 127.0.0.1:%d';" % int(port),
            "  }",
        ])
    lines.extend([
        "  var domains = %s;" % json.dumps(clean_domains, ensure_ascii=True),
        "  for (var i = 0; i < domains.length; i++) {",
        "    var d = domains[i];",
        "    if (h === d || (h.length > d.length && h.slice(-d.length - 1) === '.' + d)) {",
        "      return 'PROXY 127.0.0.1:%d';" % int(port),
        "    }",
        "  }",
        "  return 'DIRECT';",
        "}",
    ])
    return "\n".join(lines) + "\n"


def build_domain_pac_uri(port, domains, extra_domains=None, wildcards=(),
                         include_local=False, comment=""):
    script = build_domain_pac_script(
        port=port, domains=domains, extra_domains=extra_domains,
        wildcards=wildcards, include_local=include_local, comment=comment)
    b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return "data:application/x-ns-proxy-autoconfig;base64," + b64


def build_google_login_pac_script(port=NF_ACC6_PORT, extra_domains=None):
    """生成 Antigravity 同节点 Google 登录 PAC：仅谷歌认证/反重力域走 18026，其余全直连。"""
    return build_domain_pac_script(
        port=port,
        domains=GOOGLE_LOGIN_DOMAINS,
        extra_domains=extra_domains,
        wildcards=GOOGLE_LOGIN_WILDCARDS,
        include_local=True,
        comment=("// AGS-MANAGED: Antigravity 同节点登录分流（仅谷歌认证相关域名走 127.0.0.1:%d，其余直连）" % int(port)),
    )


def launch_pac_browser(url, user_data_dir, port, domains, extra_domains=None,
                       wildcards=(), include_local=False, comment="",
                       app_mode=True, label="浏览器"):
    """通用独立沙箱浏览器启动器：注入进程级 PAC，不改动系统代理与日常浏览环境。"""
    exe = _find_browser_exe()
    if not exe:
        return False, "未找到 Microsoft Edge 或 Chrome 浏览器"
    os.makedirs(user_data_dir, exist_ok=True)
    pac_uri = build_domain_pac_uri(
        port=port, domains=domains, extra_domains=extra_domains,
        wildcards=wildcards, include_local=include_local, comment=comment)

    env = os.environ.copy()
    for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
              "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        env.pop(k, None)

    args = [exe, ("--app=" + url) if app_mode else url]
    args.extend([
        "--user-data-dir=" + user_data_dir,
        "--proxy-pac-url=" + pac_uri,
        "--disable-quic",
        "--no-first-run",
        "--no-default-browser-check",
    ])
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    subprocess.Popen(args, cwd=os.path.dirname(exe), env=env, creationflags=flags)
    return True, "%s (%s PAC 独立窗口 -> 127.0.0.1:%d，非白名单域名直连)" % (
        os.path.basename(exe), label, int(port))


def auth_user_data_dir():
    """返回 Antigravity 同节点独立授权浏览器的用户数据目录（与日常 Edge 彻底隔离）。"""
    return _sandbox_user_data_dir("ag-auth-edge")


def launch_auth_browser(port=NF_ACC6_PORT, url="https://accounts.google.com/"):
    """启动全流量强制锁死指定端口的独立授权浏览器（零 PAC 白名单、禁止本机 DNS 泄露、TUN 开亦不串线）。"""
    exe = _find_browser_exe()
    if not exe:
        return False, "未找到 Microsoft Edge 或 Chrome 浏览器"
    udd = auth_user_data_dir()
    os.makedirs(udd, exist_ok=True)
    px = "http://127.0.0.1:%d" % int(port)
    env = os.environ.copy()
    for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
              "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        env.pop(k, None)
    args = [
        exe,
        url,
        "--user-data-dir=" + udd,
        "--proxy-server=" + px,
        "--proxy-bypass-list=localhost;127.0.0.1;::1;[::1];<local>",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-quic",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    subprocess.Popen(args, cwd=os.path.dirname(exe), env=env, creationflags=flags)
    return True, "%s (独立授权沙箱 -> %s，已禁直连/DNS泄露)" % (os.path.basename(exe), px)


def build_ag_launch_env(px, base_env=None):
    """构造 Antigravity App 进程级隔离环境变量（清干扰项、全大小写注入、不碰系统全局）。"""
    env = dict(base_env if base_env is not None else os.environ)
    for k in ("ELECTRON_RUN_AS_NODE", "ELECTRON_NO_ATTACH_CONSOLE",
              "ELECTRON_NO_ASAR", "ELECTRON_ENABLE_STACK_DUMPING",
              "NODE_OPTIONS"):
        env.pop(k, None)
    for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
              "ALL_PROXY", "all_proxy", "GRPC_PROXY", "grpc_proxy"):
        env[k] = px
    env["NO_PROXY"] = NO_PROXY_VALUE
    env["no_proxy"] = NO_PROXY_VALUE
    return env


def build_ag_launch_args(exe, px):
    """构造 Antigravity App 进程级隔离启动参数（锁死代理 + 禁用 QUIC/WebRTC UDP/本机 DNS 直连）。"""
    return [
        exe,
        "--remote-debugging-port=0",
        "--proxy-server=%s" % px,
        "--proxy-bypass-list=localhost;127.0.0.1;::1;[::1];<local>",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-quic",
    ]


def launch_muse_browser(port=MUSE_PORT, extra_domains=None, url=MUSE_URL):
    """拉起独立 Edge/Chrome 应用窗口访问 Muse（仅白名单域走 port，其余国内直连）。"""
    return launch_pac_browser(
        url=url,
        user_data_dir=muse_user_data_dir(),
        port=port,
        domains=MUSE_PROXY_DOMAINS,
        extra_domains=extra_domains,
        app_mode=True,
        label="Muse",
    )


def log(msg):
    line = "[%s] %s" % (time.strftime("%H:%M:%S"), msg)
    print(line, flush=True)
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        if os.path.getsize(LOG) > 512 * 1024:
            with open(LOG, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()[-1000:]
            tmp = LOG + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.writelines(lines)
            os.replace(tmp, LOG)
    except Exception:
        pass

def _shortcut_alert(msg, shortcut=False):
    log(msg)
    if shortcut and os.name == "nt":
        try:
            ctypes.windll.user32.MessageBoxW(0, msg, "Antigravity 启动门禁", 0x10)
        except Exception:
            pass


def main():
    args = set(sys.argv[1:])
    shortcut = "--shortcut" in args
    log("=== launch_antigravity start ===")
    # C1.1① —— TUN 不得作为实现手段：参数已移除，遇到即拒绝（GAP-11 整改）
    if "--tun" in args:
        log("拒绝启动：--tun 已于 2026-11-18 移除（PROJECT_SPEC.md §C1.1①）。"
            "本程序不得用 TUN 作为实现手段，请使用默认的进程级注入。")
        print("ERROR: --tun removed. TUN is not a permitted transport for this tool "
              "(see PROJECT_SPEC.md §C1.1).", file=sys.stderr)
        sys.exit(2)
    try:
        all_proxies = api("GET", "/proxies")
    except Exception as e:
        _shortcut_alert(
            "Clash Verge / mihomo 未运行，严禁裸连启动 Antigravity。\n请先启动 Clash Verge 与 Antigravity 代理面板。（%s）" % e,
            shortcut=shortcut)
        sys.exit(2)
    group = find_main_group(all_proxies)
    if not group:
        _shortcut_alert("未找到含美区节点的主选择组，请检查 Clash 订阅。", shortcut=shortcut)
        sys.exit(2)
    snap = api("GET", "/proxies/" + group)
    members = snap.get("all", [])

    # 1) 严格基于 18026 (acc6-listener) 对账与实测（绝不改动机主主组，绝不自动兜底换节点）
    reconcile_runtime_listeners()
    eg_cur = resolve_egress(group=group, prefer_port=NF_ACC6_PORT, strict_port=True)
    cur_node = eg_cur.get("proxy") if eg_cur.get("ok") else None
    cur_url = eg_cur.get("url") or ("http://127.0.0.1:%d" % NF_ACC6_PORT)
    log("主组=%r 18026当前绑定=%r (ok=%s)" % (group, cur_node, eg_cur.get("ok")))

    if eg_cur.get("ok") and cur_node:
        cur = test_current_exit(cur_url, check_google=("--probe-all" in args))
        cur_clean = bool(cur.get("clean"))
        log("18026出口: ip=%s country=%s gemini=%s blocked=%s clean=%s" % (
            cur.get("ip"), cur.get("country"), cur.get("gemini_http"),
            cur.get("region_blocked"), cur_clean))
        if not cur_clean:
            log("WARN: 当前选定节点 %r 不可用/断联，严禁自动换线兜底或直连" % cur_node)

    # 2) 全局状态：只读、不干预（AGS-SPEC C1.1②）
    try:
        tun_on = bool((api("GET", "/configs").get("tun") or {}).get("enable"))
        if tun_on:
            log("TUN: 开启中（机主设置，不干预）——App 与登录授权仍严格走 18026")
        else:
            log("TUN: 关闭（机主设置，不干预）")
    except Exception as e:
        log("WARN: 读取 TUN 状态失败(%s)，不影响启动" % e)

    # 3) 启动前门禁（FR-12 / C5）：严格锁定 18026，绝不回退共用 mixed-port(7897)、换线或直连
    if "--no-launch" not in args:
        unproxied = find_unproxied_antigravity_pids()
        if unproxied:
            pids_s = ", ".join(str(pid) for pid, _ in unproxied)
            _shortcut_alert(
                "拒绝启动：检测到已有未走面板代理的 Antigravity 进程 (PID=%s)。\n"
                "因 Electron 单实例机制此时启动会被旧裸连窗口接管，请先关闭旧窗口后再启动。" % pids_s,
                shortcut=shortcut)
            sys.exit(4)

        pf_ok, rep = preflight(
            group=group, check_google=False,
            prefer_port=NF_ACC6_PORT, strict_port=True)
        for c in rep.get("checks", []):
            log("  门禁 %-18s %s  %s" % (c["item"], "PASS" if c["ok"] else "FAIL", c["detail"]))
        for w in rep.get("warnings", []):
            log("  提示 %s" % w)
        if not pf_ok:
            fails = [c["detail"] for c in rep.get("checks", []) if not c["ok"]]
            _shortcut_alert(
                "拒绝启动：18026 出口未就绪或绑定节点已断联，已阻止直连与自动换线。\n原因：%s\n请打开 Antigravity 代理面板检查或手工重选节点。" % ("；".join(fails) or "未知"),
                shortcut=shortcut)
            sys.exit(3)

    # 4) launch apps —— 进程级注入 18026 代理，不碰系统全局设置
    if "--no-launch" not in args:
        eg = require_egress(
            group=group, prefer_port=NF_ACC6_PORT, strict_port=True)  # C6：唯一出口真相
        px = eg["url"]
        if eg.get("binding_risk"):
            log("WARN: 出口绑定存在风险 —— %s" % eg.get("reason"))
        child_env = build_ag_launch_env(px)
        try:
            import login_guard as _lg
            # CLI 短命进程绝不启动寄宿在当前进程内的 18029 HTTP PAC（退出即变死链）；
            # 若面板在运行，面板看门狗会自动热托管 18029，否则自动清理遗留死 PAC。
            lg = _lg.heal_silent(proxy=px, deploy_webview_pac=True, deploy_system_pac=False)
            if lg.get("healed"):
                log("登录链路已自愈: %s" % lg.get("summary"))
            elif lg.get("failed"):
                log("WARN: 登录链路存在待处理项: %s" % lg.get("summary"))
        except Exception as e:
            log("WARN: 登录链路自愈异常（不影响启动）: %s" % str(e)[:60])
        log("进程级代理: %s（%s）" % (px, eg.get("reason")))
        for a in find_apps():
            exe = a["path"]
            if os.path.exists(exe):
                cmd = build_ag_launch_args(exe, px)
                try:
                    subprocess.Popen(cmd, cwd=os.path.dirname(exe), env=child_env,
                                     creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP)
                    log("已启动: %s（进程隔离 + 禁本机DNS/QUIC/非代理UDP）" % os.path.basename(exe))
                except Exception as e:
                    log("WARN: 启动 %s 失败: %s" % (os.path.basename(exe), e))
            else:
                log("WARN: 找不到 %s" % exe)
    log("=== done ===")

if __name__ == "__main__":
    main()
