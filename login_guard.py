# -*- coding: utf-8 -*-
"""login_guard.py — Antigravity 登录链路守卫（同节点隔离 + 日常浏览器零劫持）

2026-11-28 终版要点（聚焦 Antigravity App 18026）：
  1. 彻底废除系统 hosts 硬编码写入（清理历史遗留的 AGS-GOOGLE-FIX hosts 区块）。
  2. 彻底停止修改日常 Edge(Default) 的 Preferences 代理配置（避免强锁 pac_mandatory
     导致日常 Edge 或开 TUN 浏览 Google 时报断连），若发现旧版残留 PAC 自动清理还原。
  3. BeyondCorpPAC（内置 <webview>）仅在面板拉起 App 时按需部署，严格指向 18026
     （除 localhost/127.0.0.1/::1 外零 DIRECT 回退），App/面板退出及冷启动时自动清理。
  4. 外部谷歌授权登录统一由面板独立沙箱「授权浏览器」（launch_auth_browser）承载，
     物理隔离日常 Edge、Profile 1..4 与 TUN。
"""
import base64
import ctypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import subprocess
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
HOSTS = r"C:\Windows\System32\drivers\etc\hosts"
EDGE_BACKUP_PATH = os.path.join(HERE, ".edge_default_proxy_backup.json")
INET_PAC_BACKUP_PATH = os.path.join(HERE, ".inet_pac_backup.json")
OMEGA_EXT_ID = "fnbemgdobbciiofjfaoaajboakejkdbo"
OMEGA_BAK_PATH = os.path.join(os.path.dirname(HERE), "SwitchyOmega-Antigravity18026.bak")
PROXY_PORT = 18026
SYSTEM_PAC_PORT = 18029
SYSTEM_PAC_PATH_PREFIX = "/ag-google-login.pac"
PROXY = "http://127.0.0.1:%d" % PROXY_PORT
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Antigravity 内置 BeyondCorpPAC 查找的两个扩展 ID（见 app.asar）
EXT_IDS = [
    "aihpiglmnhnhijdnjghpfnlledckkhja",
    "mnhjodcoklifmaholfognbdkgohlcbmg",
]
PAC_NAME = "beyondcorp_bundled.pac.js"
PAC_VERSION = "1.0.0"

HOSTS_BEGIN = "# ==== AGS-GOOGLE-FIX BEGIN"
HOSTS_END = "# ==== AGS-GOOGLE-FIX END"

# 与 Antigravity App（18026）同节点一致的全谷歌生态域名兜底表（优先复用 launch_antigravity 权威源）
EDGE_GOOGLE_LOGIN_DOMAINS = (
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


def _pac_body(port=None):
    """生成内置 <webview> 强制代理 PAC：除回环/本机外全部走 127.0.0.1:<port>，严禁直连回退。"""
    p = int(port or PROXY_PORT)
    return (
        "// AGS-MANAGED-WEBVIEW: strict single-node proxy (no DIRECT fallback)\n"
        "function FindProxyForURL(url, host) {\n"
        "  var h = (host || '').toLowerCase();\n"
        "  if (!h || isPlainHostName(h) || shExpMatch(h, 'localhost') ||\n"
        "      shExpMatch(h, '127.*') || h === '::1' || h === '[::1]' ||\n"
        "      shExpMatch(h, '*.local')) {\n"
        "    return 'DIRECT';\n"
        "  }\n"
        "  return 'PROXY 127.0.0.1:%d';\n"
        "}\n" % p
    )


def _active_proxy_info(proxy=None):
    """动态解析当前有效代理 (url, port)，优先与 resolve_egress(strict_port=True) 保持一致。"""
    if proxy:
        m = re.search(r":(\d+)(?:$|/)", str(proxy))
        port = int(m.group(1)) if m else PROXY_PORT
        return str(proxy), port
    try:
        import launch_antigravity as _la
        eg = _la.resolve_egress(prefer_port=_la.NF_ACC6_PORT, strict_port=True)
        if eg and eg.get("url") and eg.get("port"):
            return str(eg["url"]), int(eg["port"])
    except Exception:
        pass
    return PROXY, PROXY_PORT


def _chrome_userdata_dirs():
    lad = os.environ.get("LOCALAPPDATA", "")
    if not lad:
        return []
    return [
        os.path.join(lad, "Google", "Chrome", "User Data"),
        os.path.join(lad, "Google", "Chrome Beta", "User Data"),
        os.path.join(lad, "Google", "Chrome SxS", "User Data"),
    ]


def _pac_paths():
    paths = []
    for ud in _chrome_userdata_dirs():
        for ext in EXT_IDS:
            paths.append(os.path.join(ud, "Default", "Extensions", ext,
                                      PAC_VERSION, PAC_NAME))
    return paths


def _read_text(path, default=""):
    for enc in ("utf-8-sig", "gbk"):
        try:
            with open(path, encoding=enc) as f:
                return f.read()
        except UnicodeDecodeError:
            continue
        except Exception:
            return default
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return default


def _short(path):
    return path.replace(os.environ.get("LOCALAPPDATA", ""), "%LOCALAPPDATA%")


def _edge_user_data_dir():
    lad = os.environ.get("LOCALAPPDATA", "")
    if not lad:
        return ""
    return os.path.join(lad, "Microsoft", "Edge", "User Data")


def _edge_default_prefs_path():
    ud = _edge_user_data_dir()
    return os.path.join(ud, "Default", "Preferences") if ud else ""


def _edge_google_pac_script(port=None):
    """生成 Edge Default 专属登录分流 PAC：复用 launch_antigravity 单一域名权威源。"""
    p = int(port or PROXY_PORT)
    try:
        import launch_antigravity as _la
        return _la.build_google_login_pac_script(port=p)
    except Exception:
        pass
    exact_or_sub = json.dumps(list(EDGE_GOOGLE_LOGIN_DOMAINS), ensure_ascii=True)
    return (
        "// AGS-MANAGED: Antigravity 同节点登录分流（仅谷歌认证相关域名走 127.0.0.1:%d，其余直连）\n"
        "function FindProxyForURL(url, host) {\n"
        "  var h = (host || '').toLowerCase();\n"
        "  if (!h || isPlainHostName(h) || shExpMatch(h, '127.*') ||\n"
        "      h === 'localhost' || h === '::1' || h === '[::1]' ||\n"
        "      shExpMatch(h, '*.local') || shExpMatch(h, '192.168.*') ||\n"
        "      shExpMatch(h, '10.*') || shExpMatch(h, '172.1[6-9].*') ||\n"
        "      shExpMatch(h, '172.2[0-9].*') || shExpMatch(h, '172.3[0-1].*')) {\n"
        "    return 'DIRECT';\n"
        "  }\n"
        "  if (shExpMatch(h, '*.google.*') || shExpMatch(h, 'google.*')) {\n"
        "    return 'PROXY 127.0.0.1:%d';\n"
        "  }\n"
        "  var domains = %s;\n"
        "  for (var i = 0; i < domains.length; i++) {\n"
        "    var d = domains[i];\n"
        "    if (h === d || (h.length > d.length && h.slice(-d.length - 1) === '.' + d)) {\n"
        "      return 'PROXY 127.0.0.1:%d';\n"
        "    }\n"
        "  }\n"
        "  return 'DIRECT';\n"
        "}\n"
    ) % (p, p, exact_or_sub, p)


def _edge_google_pac_uri(port=None):
    raw = _edge_google_pac_script(port).encode("utf-8")
    return "data:application/x-ns-proxy-autoconfig;base64," + base64.b64encode(raw).decode("ascii")


def _is_ags_managed_edge_proxy(px):
    if not isinstance(px, dict) or px.get("mode") != "pac_script":
        return False
    pac_url = str(px.get("pac_url") or "")
    if not pac_url.startswith("data:") or "," not in pac_url:
        return False
    try:
        decoded = base64.b64decode(pac_url.split(",", 1)[1]).decode("utf-8", errors="ignore")
        return "AGS-MANAGED" in decoded
    except Exception:
        return False


def _edge_running_profiles():
    """检测正在运行的日常 Edge 进程（排除面板独立沙箱），返回 {'default': bool, 'other_profiles': [str]}。"""
    info = {"default": False, "other_profiles": []}
    try:
        import psutil as _ps
        other = set()
        for p in _ps.process_iter(["name", "cmdline"]):
            if (p.info.get("name") or "").lower() != "msedge.exe":
                continue
            cmd = " ".join(p.info.get("cmdline") or [])
            low = cmd.lower()
            if "--type=" in low:
                continue
            # 面板管理的独立沙箱目录（ag-auth-edge / muse-edge）不干扰默认 Edge
            if "antigravitypanel" in low:
                continue
            m = re.search(r'--profile-directory=(?:"([^"]+)"|(\S+))', cmd, re.I)
            if m:
                prof = (m.group(1) or m.group(2) or "").strip()
                if prof.lower() == "default":
                    info["default"] = True
                elif prof:
                    other.add(prof)
            elif "--user-data-dir=" not in low:
                info["default"] = True
        info["other_profiles"] = sorted(other)
    except Exception:
        pass
    return info


def _edge_default_running():
    return bool(_edge_running_profiles().get("default"))


def _edge_last_used_profile():
    ud = _edge_user_data_dir()
    if not ud:
        return None
    ls_path = os.path.join(ud, "Local State")
    if not os.path.isfile(ls_path):
        return None
    try:
        data = json.loads(_read_text(ls_path, "{}"))
        return (data.get("profile") or {}).get("last_used")
    except Exception:
        return None


def edge_conflict_state():
    """检测系统默认浏览器与 Edge 多 Profile 串线风险。返回 (ok:bool, detail:str, meta:dict)。"""
    meta = {"default_browser": None, "last_used": None, "other_profiles": [], "default_running": False}
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
        ) as k:
            meta["default_browser"] = str(winreg.QueryValueEx(k, "ProgId")[0])
    except Exception:
        pass

    running = _edge_running_profiles()
    meta["default_running"] = running["default"]
    meta["other_profiles"] = running["other_profiles"]
    last_used = _edge_last_used_profile()
    meta["last_used"] = last_used

    prog = (meta["default_browser"] or "").upper()
    if prog and "EDGE" not in prog:
        return False, "系统默认浏览器非 Edge（%s），自动弹出的 OAuth 授权可能绕过 18026" % meta["default_browser"], meta
    if running["other_profiles"]:
        return False, "检测到 Edge 其他分身正在运行（%s），拉起外部登录将直接串入对应节点！" % ", ".join(running["other_profiles"]), meta
    if last_used and last_used.lower() != "default":
        return False, "Edge 上次活跃分身为 %s（非 Default），建议先在面板点「同节点浏览器」或切回 Default" % last_used, meta
    return True, "Edge 默认分身就绪（无多账号分身抢占）", meta


def edge_pac_state(proxy=None):
    """检查日常 Edge(Default) 是否洁净（不再被面板注入 AGS-MANAGED 强制 PAC）。"""
    pref_path = _edge_default_prefs_path()
    if not pref_path or not os.path.isfile(pref_path):
        return True, "未检测到默认 Edge 配置（跳过）"
    try:
        data = json.loads(_read_text(pref_path, "{}"))
    except Exception as e:
        return False, "Edge Preferences 解析失败: %s" % str(e)[:40]
    px = data.get("proxy") if isinstance(data, dict) else None
    if _is_ags_managed_edge_proxy(px):
        return False, "日常 Edge Default 仍残留面板旧版强制 PAC（应清理还原，改用面板「授权浏览器」）"
    return True, "日常 Edge Default 洁净（未劫持；外跳授权请用面板「授权浏览器」）"


def _backup_edge_proxy_if_needed(cur_proxy):
    """首次托管 Edge Default 时保存原始 proxy 设置；若已是 AGS-MANAGED 且无备份，记为清除恢复。"""
    if os.path.isfile(EDGE_BACKUP_PATH):
        return
    try:
        payload = {
            "had_proxy": (cur_proxy is not None) and (not _is_ags_managed_edge_proxy(cur_proxy)),
            "proxy": None if _is_ags_managed_edge_proxy(cur_proxy) else cur_proxy,
        }
        tmp = EDGE_BACKUP_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=1)
        os.replace(tmp, EDGE_BACKUP_PATH)
    except Exception:
        pass


def heal_edge_pac(proxy=None):
    """备份原始配置并将默认 Edge(Default) 的谷歌登录 PAC 更新到当前 Antigravity 端口。"""
    pref_path = _edge_default_prefs_path()
    if not pref_path or not os.path.isfile(pref_path):
        return []
    ok, _ = edge_pac_state(proxy)
    if ok:
        return []
    _, active_port = _active_proxy_info(proxy)
    try:
        raw_txt = _read_text(pref_path, "")
        if not raw_txt or not raw_txt.strip():
            return ["Edge Default 配置暂不可读或为空，跳过写入以防覆盖原设置"]
        try:
            data = json.loads(raw_txt)
        except Exception as je:
            return ["Edge Default 配置 JSON 解析失败，跳过写入: %s" % str(je)[:40]]
        if not isinstance(data, dict):
            return ["Edge Default 配置结构异常，跳过修改"]

        _backup_edge_proxy_if_needed(data.get("proxy"))
        data["proxy"] = {
            "bypass_list": "",
            "mode": "pac_script",
            "pac_mandatory": True,
            "pac_url": _edge_google_pac_uri(active_port),
        }
        tmp = pref_path + ".ags-tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, pref_path)
        note = "已更新默认 Edge 登录 PAC -> 127.0.0.1:%d" % active_port
        if _edge_default_running():
            note += "（检测到 Edge 正在运行，建议重开一次 Edge 使其热生效）"
        return [note]
    except Exception as e:
        try:
            tmp = pref_path + ".ags-tmp"
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
        return ["更新默认 Edge PAC 失败: %s" % str(e)[:60]]


def restore_edge_pac():
    """面板或面板启动的 App 退出后，还原 Edge Default 原始代理设置（不影响日常与单独启动）。"""
    pref_path = _edge_default_prefs_path()
    if not pref_path or not os.path.isfile(pref_path):
        return False, "无 Edge 配置"
    try:
        raw_txt = _read_text(pref_path, "")
        if not raw_txt.strip():
            return False, "Edge 配置为空"
        data = json.loads(raw_txt)
        if not isinstance(data, dict):
            return False, "Edge 配置结构异常"
        if not _is_ags_managed_edge_proxy(data.get("proxy")):
            return True, "Edge 未处于面板托管状态"

        backup = None
        if os.path.isfile(EDGE_BACKUP_PATH):
            try:
                backup = json.loads(_read_text(EDGE_BACKUP_PATH, "{}"))
            except Exception:
                backup = None

        if isinstance(backup, dict) and backup.get("had_proxy") and isinstance(backup.get("proxy"), dict):
            data["proxy"] = backup["proxy"]
        else:
            data.pop("proxy", None)

        tmp = pref_path + ".ags-tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, pref_path)
        if os.path.isfile(EDGE_BACKUP_PATH):
            try:
                os.remove(EDGE_BACKUP_PATH)
            except Exception:
                pass
        return True, "已还原 Edge Default 原始代理设置"
    except Exception as e:
        return False, "还原 Edge 配置失败: %s" % str(e)[:50]


def tun_state():
    """只读探测 Wintun/Meta TUN 网卡是否开启。面板尊重机主自主选择，绝不干预。"""
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "Get-NetAdapter | Where-Object { $_.InterfaceDescription -like '*Wintun*' "
             "-or $_.Name -like '*Meta*' } | Select-Object -ExpandProperty Status"],
            capture_output=True, text=True, timeout=6,
            creationflags=_NO_WINDOW)
        statuses = [s.strip() for s in (r.stdout or "").splitlines() if s.strip()]
        up = [s for s in statuses if s.lower() == "up"]
        if up:
            return True, "TUN 开启（面板启动的 App 与登录仍严格锁死 18026，不受 TUN 影响）"
        return False, "TUN 关闭（纯进程隔离）"
    except Exception as e:
        return False, "TUN 状态读取异常: %s" % str(e)[:50]


def heal_tun():
    """尊重机主 TUN 开关：保留空实现。"""
    return []


# ---------------------------------------------------------------------------
# 全局 hosts 清理（移除旧版写入的死 IP，防止干扰单独启动的 App 与 Clash DNS）
# ---------------------------------------------------------------------------
def has_ags_hosts_block():
    for line in _read_text(HOSTS, "").splitlines():
        if line.strip().startswith(HOSTS_BEGIN):
            return True
    return False


def clean_hosts():
    """清除历史版本写入系统 hosts 的 AGS-GOOGLE-FIX 区块。"""
    if not os.path.isfile(HOSTS) or not has_ags_hosts_block():
        return []
    lines = _read_text(HOSTS, "").splitlines()
    out, in_block = [], False
    for line in lines:
        s = line.strip()
        if s.startswith(HOSTS_BEGIN):
            in_block = True
            continue
        if s.startswith(HOSTS_END):
            in_block = False
            continue
        if not in_block:
            out.append(line)
    # 去掉区块前多余连续空行
    while out and not out[-1].strip():
        out.pop()
    raw = ("\n".join(out) + "\n").encode("utf-8")
    tmp = HOSTS + ".ags-tmp"
    try:
        try:
            with open(tmp, "wb") as f:
                f.write(raw)
            os.replace(tmp, HOSTS)
        except OSError:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except Exception:
                pass
            with open(HOSTS, "wb") as f:
                f.write(raw)
        subprocess.run(["ipconfig", "/flushdns"],
                       capture_output=True, timeout=10,
                       creationflags=_NO_WINDOW)
        return ["已清理系统 hosts 中的旧版 AGS-GOOGLE-FIX 固定 IP（避免污染单独启动与 DNS）"]
    except Exception as e:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
        return ["清理旧 hosts 区块失败（需管理员权限，可手工删除）: %s" % str(e)[:60]]


# ---------------------------------------------------------------------------
# 内置 <webview> BeyondCorp PAC 生命周期管理（仅面板 App 运行期间启用）
# ---------------------------------------------------------------------------
def heal_pac(proxy=None):
    """按需写入内置 webview 强制 PAC 文件（除回环外全部走 18026，无 DIRECT 回退）。"""
    _, active_port = _active_proxy_info(proxy)
    body = _pac_body(active_port)
    fixes = []
    for p in _pac_paths():
        tmp = p + ".ags-tmp"
        try:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(body)
            os.replace(tmp, p)
            fixes.append("webview PAC 就绪(%d): %s" % (active_port, _short(p)))
        except Exception as e:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except Exception:
                pass
            fixes.append("webview PAC 写入失败 %s: %s" % (_short(p), str(e)[:50]))
    return fixes


def cleanup_pac():
    """清除由面板写入的 webview PAC 文件，保证单独启动 Antigravity App 时不受任何影响。"""
    removed = 0
    for p in _pac_paths():
        if not os.path.isfile(p):
            continue
        try:
            txt = _read_text(p, "")
            if "AGS-MANAGED-WEBVIEW" in txt or ("PROXY 127.0.0.1:%d" % PROXY_PORT) in txt:
                os.remove(p)
                removed += 1
        except Exception:
            pass
    return removed


# ---------------------------------------------------------------------------
# 系统级按需 Google 登录 PAC（http://127.0.0.1:18029 + WinINET AutoConfigURL）
# 仅把 Google 认证/Antigravity 域名分流到 18026，其余国内日常流量 100% 直连；
# 不改 ProxyEnable、不开 TUN、日常 Edge 已打开时也能热生效，退出自动还原。
# ---------------------------------------------------------------------------
_INET_SETTINGS_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_PAC_LOCK = threading.RLock()
_PAC_STATE = {"server": None, "thread": None, "port": 0, "proxy": None, "rev": 1}


def _is_ags_system_pac_url(url):
    return bool(re.match(r"^https?://127\.0\.0\.1:\d+/ag-google-login\.pac(?:\?.*)?$", str(url or "").strip(), re.I))


def _read_inet_settings():
    res = {"proxy_enable": 0, "proxy_server": "", "auto_config_url": ""}
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_SETTINGS_SUBKEY) as k:
            try:
                res["proxy_enable"] = int(winreg.QueryValueEx(k, "ProxyEnable")[0] or 0)
            except OSError:
                pass
            try:
                res["proxy_server"] = str(winreg.QueryValueEx(k, "ProxyServer")[0] or "").strip()
            except OSError:
                pass
            try:
                res["auto_config_url"] = str(winreg.QueryValueEx(k, "AutoConfigURL")[0] or "").strip()
            except OSError:
                pass
    except Exception:
        pass
    return res


def _notify_inet_settings_changed():
    try:
        wininet = ctypes.WinDLL("wininet", use_last_error=True)
        wininet.InternetSetOptionW(None, 39, None, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(None, 37, None, 0)  # INTERNET_OPTION_REFRESH
    except Exception:
        pass


def _write_auto_config_url(url):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_SETTINGS_SUBKEY, 0, winreg.KEY_SET_VALUE) as k:
        if url:
            winreg.SetValueEx(k, "AutoConfigURL", 0, winreg.REG_SZ, str(url))
        else:
            try:
                winreg.DeleteValue(k, "AutoConfigURL")
            except FileNotFoundError:
                pass
    _notify_inet_settings_changed()


def _extract_fallback_proxy(proxy_server):
    raw = str(proxy_server or "").strip()
    if not raw:
        return ""
    if "=" in raw:
        for seg in raw.split(";"):
            k, _, v = seg.partition("=")
            if k.strip().lower() in ("https", "http") and v.strip():
                return v.strip()
        return ""
    return raw


def _build_system_pac_script(proxy=None):
    _, active_port = _active_proxy_info(proxy)
    base_pac = _edge_google_pac_script(active_port)
    inet = _read_inet_settings()
    if inet["proxy_enable"] == 1:
        fb = _extract_fallback_proxy(inet["proxy_server"])
        if fb and ("'" not in fb) and ('"' not in fb):
            idx = base_pac.rfind("return 'DIRECT';")
            if idx != -1:
                base_pac = base_pac[:idx] + ("return 'PROXY %s; DIRECT';" % fb) + base_pac[idx + len("return 'DIRECT';"):]
    return base_pac


class _PacHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path_only = (self.path or "").split("?", 1)[0]
        if path_only != SYSTEM_PAC_PATH_PREFIX:
            self.send_response(404)
            self.end_headers()
            return
        now = time.monotonic()
        with _PAC_LOCK:
            proxy = _PAC_STATE.get("proxy")
            c_ts = float(_PAC_STATE.get("cache_ts") or 0.0)
            c_body = _PAC_STATE.get("cache_body")
            c_proxy = _PAC_STATE.get("cache_proxy")
        if c_body is not None and c_proxy == proxy and (now - c_ts) < 2.0:
            body = c_body
        else:
            body = _build_system_pac_script(proxy).encode("utf-8")
            with _PAC_LOCK:
                _PAC_STATE["cache_ts"] = now
                _PAC_STATE["cache_body"] = body
                _PAC_STATE["cache_proxy"] = proxy
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


def ensure_system_pac_server(proxy=None):
    with _PAC_LOCK:
        if proxy is not None:
            _PAC_STATE["proxy"] = proxy
        srv = _PAC_STATE.get("server")
        if srv is not None:
            return int(_PAC_STATE["port"])
        for cand in (SYSTEM_PAC_PORT, 0):
            try:
                srv = ThreadingHTTPServer(("127.0.0.1", cand), _PacHandler)
                srv.daemon_threads = True
                port = int(srv.server_address[1])
                t = threading.Thread(target=srv.serve_forever, name="ags-pac-http", daemon=True)
                t.start()
                _PAC_STATE["server"] = srv
                _PAC_STATE["thread"] = t
                _PAC_STATE["port"] = port
                return port
            except OSError:
                continue
        raise RuntimeError("无法启动本地 PAC HTTP 服务")


def stop_system_pac_server():
    with _PAC_LOCK:
        srv = _PAC_STATE.get("server")
        _PAC_STATE["server"] = None
        _PAC_STATE["thread"] = None
        _PAC_STATE["port"] = 0
    if srv is not None:
        try:
            srv.shutdown()
        except Exception:
            pass
        try:
            srv.server_close()
        except Exception:
            pass


def _backup_inet_pac_if_needed(cur_url):
    if os.path.isfile(INET_PAC_BACKUP_PATH):
        return
    try:
        had = bool(cur_url) and (not _is_ags_system_pac_url(cur_url))
        payload = {"had_url": had, "auto_config_url": cur_url if had else ""}
        tmp = INET_PAC_BACKUP_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=1)
        os.replace(tmp, INET_PAC_BACKUP_PATH)
    except Exception:
        pass


def _probe_local_pac_alive(url, timeout=1.5):
    """跨进程探活：直连检查本地 127.0.0.1 PAC HTTP 服务是否仍在响应 AGS-MANAGED 脚本。"""
    u = str(url or "").strip()
    if not _is_ags_system_pac_url(u):
        return False
    try:
        # 显式使用空 ProxyHandler，避开父进程可能继承的 HTTP_PROXY/ALL_PROXY 环境变量
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(urllib.request.Request(u, method="GET"), timeout=timeout) as resp:
            if resp.status != 200:
                return False
            body = resp.read(2048).decode("utf-8", errors="ignore")
            return "AGS-MANAGED" in body
    except Exception:
        return False


def system_pac_state(proxy=None, require_active=False):
    """检查 WinINET AutoConfigURL 同节点登录分流状态。返回 (ok:bool, detail:str)。"""
    inet = _read_inet_settings()
    cur_url = inet["auto_config_url"]
    _, active_port = _active_proxy_info(proxy)
    with _PAC_LOCK:
        srv_running = _PAC_STATE.get("server") is not None
        srv_port = int(_PAC_STATE.get("port") or 0)
    peer_alive = False
    if (not srv_running) and _is_ags_system_pac_url(cur_url):
        peer_alive = _probe_local_pac_alive(cur_url)
    if require_active:
        expected_prefix = "http://127.0.0.1:%d%s" % (srv_port, SYSTEM_PAC_PATH_PREFIX) if srv_port else ""
        if (srv_running and cur_url.startswith(expected_prefix)) or peer_alive:
            return True, "系统谷歌 PAC 热挂载中 (%s -> 127.0.0.1:%d，其余直连)" % (cur_url.split("?", 1)[0], active_port)
        return False, "系统谷歌 PAC 未挂载或未就绪（外部浏览器弹出登录将直连）"
    if _is_ags_system_pac_url(cur_url) and not (srv_running or peer_alive):
        return False, "检测到上次遗留的系统 PAC (%s)，应清理还原" % cur_url
    if _is_ags_system_pac_url(cur_url) and (srv_running or peer_alive):
        return True, "系统谷歌 PAC 运行中（%s；退出时将自动还原）" % (
            "由运行中面板托管" if peer_alive and not srv_running else "App 未运行")
    return True, "系统 AutoConfigURL 洁净（面板拉起 App 时按需启用）"


def heal_system_pac(proxy=None, force_refresh=False):
    """启动本地 PAC HTTP 服务并热挂载 WinINET AutoConfigURL（不影响 ProxyEnable 与国内直连）。"""
    try:
        port = ensure_system_pac_server(proxy)
        inet = _read_inet_settings()
        cur_url = inet["auto_config_url"]
        _backup_inet_pac_if_needed(cur_url)
        with _PAC_LOCK:
            if force_refresh:
                _PAC_STATE["rev"] = int(_PAC_STATE.get("rev") or 1) + 1
                _PAC_STATE["cache_ts"] = 0.0
            rev = int(_PAC_STATE.get("rev") or 1)
        target_url = "http://127.0.0.1:%d%s?v=%d" % (port, SYSTEM_PAC_PATH_PREFIX, rev)
        if cur_url != target_url or force_refresh:
            _write_auto_config_url(target_url)
            _, active_port = _active_proxy_info(proxy)
            return ["系统谷歌登录 PAC 已热生效 -> 127.0.0.1:%d（其余国内直连）" % active_port]
        return []
    except Exception as e:
        return ["系统谷歌 PAC 挂载失败: %s" % str(e)[:60]]


def restore_system_pac():
    """停止本地 PAC HTTP 服务并还原系统原有的 AutoConfigURL。"""
    stop_system_pac_server()
    try:
        inet = _read_inet_settings()
        cur_url = inet["auto_config_url"]
        has_backup = os.path.isfile(INET_PAC_BACKUP_PATH)
        if not _is_ags_system_pac_url(cur_url) and not has_backup:
            return True, "系统 AutoConfigURL 未处于面板托管状态"
        backup = None
        if has_backup:
            try:
                backup = json.loads(_read_text(INET_PAC_BACKUP_PATH, "{}"))
            except Exception:
                backup = None
        if _is_ags_system_pac_url(cur_url):
            if isinstance(backup, dict) and backup.get("had_url") and backup.get("auto_config_url"):
                _write_auto_config_url(backup["auto_config_url"])
            else:
                _write_auto_config_url("")
        if has_backup:
            try:
                os.remove(INET_PAC_BACKUP_PATH)
            except Exception:
                pass
        return True, "已还原系统 AutoConfigURL"
    except Exception as e:
        return False, "还原系统 AutoConfigURL 失败: %s" % str(e)[:50]


def _edge_secure_prefs_path():
    ud = _edge_user_data_dir()
    return os.path.join(ud, "Default", "Secure Preferences") if ud else ""


def _read_omega_ldb_profiles():
    """从 Edge Default Local Extension Settings 读取 SwitchyOmega MV3 最新规则与配置。"""
    ud = _edge_user_data_dir()
    if not ud:
        return {}
    ldb_dir = os.path.join(ud, "Default", "Local Extension Settings", OMEGA_EXT_ID)
    if not os.path.isdir(ldb_dir):
        return {}
    blobs = []
    for fn in sorted(os.listdir(ldb_dir)):
        if fn.endswith((".log", ".ldb")):
            try:
                with open(os.path.join(ldb_dir, fn), "rb") as f:
                    blobs.append(f.read().decode("utf-8", errors="ignore"))
            except Exception:
                pass
    txt = "\n".join(blobs)
    if not txt:
        return {}
    out = {}
    dec = json.JSONDecoder()
    for m in re.finditer(r'([+\-][A-Za-z0-9_\-\s\u4e00-\u9fff]{2,32}|schemaVersion)', txt):
        key = m.group(1).strip()
        if "\n" in key or "\r" in key:
            continue
        pos = m.end()
        tail = txt[pos:pos + 24]
        val = None
        if key == "schemaVersion":
            out[key] = 2
            continue
        # 跳过 LevelDB 前缀字节，定位 JSON 起始字符（{ [ " t f 数字）
        j_off = None
        for idx, ch in enumerate(tail):
            if ch in '{["tf' or ch.isdigit():
                j_off = pos + idx
                break
        if j_off is None:
            continue
        try:
            val, _ = dec.raw_decode(txt, j_off)
            if isinstance(val, (dict, list, bool, int, float, str)):
                out[key] = val
        except Exception:
            continue
    return out


def _analyze_omega_pac(pac_js, active_port):
    """严格分析 SwitchyOmega 编译后的 PAC JS，防止局部命中 18026 造成假绿灯。

    返回 (ok:bool, issues:[str])。
    """
    issues = []
    target_token = "127.0.0.1:%d" % int(active_port)
    if target_token not in pac_js:
        return False, ["PAC 中未指向 127.0.0.1:%d" % int(active_port)]

    # 1. 解析出所有最终返回 PROXY 127.0.0.1:<active_port> 的情景模式名（如 +Antigravity-18026）
    profile_matches = list(re.finditer(r'"(\+[^"]+)":function\([^)]*\)\{', pac_js))
    target_profiles = set()
    auto_body = ""
    for i, m in enumerate(profile_matches):
        raw_name = m.group(1)
        try:
            pname = json.loads('"' + raw_name + '"')
        except Exception:
            pname = raw_name
        start = m.end()
        end = profile_matches[i + 1].start() if i + 1 < len(profile_matches) else len(pac_js)
        body = pac_js[start:end]
        if target_token in body:
            target_profiles.add(pname)
            target_profiles.add(raw_name)
        if pname == "+auto switch" or (not auto_body and "test(" in body):
            auto_body = body

    # 如果就是单固定情景模式 PAC（无 +auto switch 分流函数）
    if not auto_body:
        if target_token in pac_js:
            return True, []
        return False, ["固定代理未指向 127.0.0.1:%d" % int(active_port)]

    if not target_profiles:
        return False, ["未找到指向 127.0.0.1:%d 的情景模式" % int(active_port)]

    # 2. 提取 +auto switch 内的全部条件 -> 目标情景模式映射
    # SwitchyOmega 典型语句: if(/(?:^|\.)google\.com$/.test(e))return"+Antigravity-18026";
    rule_pairs = []
    for rm in re.finditer(r'if\(([^;{}]+?)\)return"([^"]+)"', auto_body):
        cond_js = rm.group(1)
        raw_ret = rm.group(2)
        try:
            ret_prof = json.loads('"' + raw_ret + '"')
        except Exception:
            ret_prof = raw_ret
        rule_pairs.append((cond_js, ret_prof))

    # 3. 校验核心谷歌生态域名：必须存在指向 target_profiles 的规则，且前面不能被 DIRECT/其他代理截胡
    required_checks = [
        ("google.com", (r'google\\\.com', r'google\\\.[^/]*')),
        ("googleapis.com", (r'googleapis\\\.com',)),
        ("gstatic.com", (r'gstatic\\\.com',)),
        ("recaptcha.net", (r'recaptcha\\\.net',)),
        ("google TLD / antigravity.google", (r'antigravity\\\.google', r'\(\?:\^\|\\\.\)google\$')),
        ("youtube.com", (r'youtube\\\.com',)),
        ("goog TLD", (r'\(\?:\^\|\\\.\)goog\$', r'pki\\\.goog')),
    ]

    for label, pats in required_checks:
        matched_ret = None
        for cond_js, ret_prof in rule_pairs:
            if any(re.search(p, cond_js, re.I) for p in pats):
                matched_ret = ret_prof
                break  # SwitchyOmega 按从上到下首条命中生效
        if matched_ret is None:
            issues.append("缺失 %s 规则" % label)
        elif matched_ret not in target_profiles:
            issues.append("%s->%s" % (label, matched_ret))

    return (len(issues) == 0), issues


def switchy_omega_state(proxy=None):
    """只读检查日常 Edge 中 SwitchyOmega MV3 是否覆盖系统 PAC 并错误分流谷歌链。"""
    sp_path = _edge_secure_prefs_path()
    if not sp_path or not os.path.isfile(sp_path):
        return True, "未检测到 Edge Secure Preferences（跳过 SwitchyOmega 检查）", {"conflict": False}
    try:
        sp = json.loads(_read_text(sp_path, "{}"))
    except Exception:
        return True, "Edge Secure Preferences 解析跳过", {"conflict": False}
    exts = ((sp.get("extensions") or {}).get("settings") or {})
    omega = exts.get(OMEGA_EXT_ID)
    if not isinstance(omega, dict):
        return True, "日常 Edge 未安装 SwitchyOmega MV3（系统 PAC 直接生效）", {"conflict": False}
    if omega.get("disable_reasons"):
        return True, "Edge SwitchyOmega MV3 当前未启用", {"conflict": False}
    px = (omega.get("preferences") or {}).get("proxy") or {}
    if not isinstance(px, dict) or px.get("mode") in (None, "system"):
        return True, "SwitchyOmega MV3 当前遵循系统代理（与面板 18029 PAC 完全协同）", {"conflict": False}
    if px.get("mode") == "direct":
        return False, "Edge SwitchyOmega MV3 设为[直接连接]，已屏蔽系统 PAC！请切回[系统代理]或导入 %s" % OMEGA_BAK_PATH, {
            "conflict": True, "reason": "direct", "bak_path": OMEGA_BAK_PATH
        }
    pac_url = str(px.get("pac_url") or "")
    _, active_port = _active_proxy_info(proxy)
    target_token = "127.0.0.1:%d" % active_port
    if pac_url.startswith("data:") and "," in pac_url:
        try:
            pac_js = base64.b64decode(pac_url.split(",", 1)[1]).decode("utf-8", errors="ignore")
        except Exception:
            pac_js = ""
        ok_pac, issues = _analyze_omega_pac(pac_js, active_port)
        if not ok_pac:
            brief = "；".join(issues[:3]) + ("…" if len(issues) > 3 else "")
            return False, (
                "Edge SwitchyOmega MV3 正在覆写代理且谷歌生态规则未对齐(%s)，已屏蔽系统 PAC！请导入 %s"
                % (brief, OMEGA_BAK_PATH)
            ), {"conflict": True, "reason": "pac_mismatch", "issues": issues, "bak_path": OMEGA_BAK_PATH}
        return True, "Edge SwitchyOmega MV3 全谷歌生态已与面板 127.0.0.1:%d 同步对齐" % active_port, {"conflict": False}
    if px.get("mode") == "fixed_servers" and target_token in str(px.get("server") or ""):
        return True, "Edge SwitchyOmega MV3 固定锁定 127.0.0.1:%d" % active_port, {"conflict": False}
    return False, "Edge SwitchyOmega MV3 当前策略(%s)可能覆写系统 PAC，建议检查或导入 %s" % (
        px.get("mode"), OMEGA_BAK_PATH), {"conflict": True, "reason": str(px.get("mode")), "bak_path": OMEGA_BAK_PATH}


def export_switchy_omega_antigravity_bak(out_path=None, proxy=None, fix_dead_10808=True):
    """导出完整兼容的 SwitchyOmega MV3 备份文件：保留原有 Clash-7897/直连，全谷歌生态固定走 18026。"""
    dst = out_path or OMEGA_BAK_PATH
    _, active_port = _active_proxy_info(proxy)
    cur = _read_omega_ldb_profiles()

    cfg = {
        "schemaVersion": 2,
        "-confirmDeletion": bool(cur.get("-confirmDeletion", True)),
        "-downloadInterval": int(cur.get("-downloadInterval", 1440) or 1440),
        "-enableQuickSwitch": bool(cur.get("-enableQuickSwitch", False)),
        "-monitorWebRequests": bool(cur.get("-monitorWebRequests", True)),
        "-quickSwitchProfiles": cur.get("-quickSwitchProfiles") if isinstance(cur.get("-quickSwitchProfiles"), list) else [],
        "-refreshOnProfileChange": bool(cur.get("-refreshOnProfileChange", True)),
        "-revertProxyChanges": bool(cur.get("-revertProxyChanges", True)),
        "-showExternalProfile": bool(cur.get("-showExternalProfile", True)),
        "-showInspectMenu": bool(cur.get("-showInspectMenu", True)),
        "-startupProfileName": "auto switch",
    }

    # 原封保留非冲突的有效 FixedProfile（自动清理已失效的 10808 死端口与 example.com 模板）
    for k, v in cur.items():
        if k.startswith("+") and isinstance(v, dict) and v.get("profileType") == "FixedProfile":
            if k == "+Antigravity-18026":
                continue
            fb = v.get("fallbackProxy") or {}
            fb_host = str(fb.get("host") or "").lower()
            fb_port = int(fb.get("port") or 0)
            if fb_host == "proxy.example.com" or (fix_dead_10808 and k == "+美区代理" and fb_port == 10808):
                continue
            cfg[k] = v

    if "+Clash-7897" not in cfg:
        cfg["+Clash-7897"] = {
            "bypassList": [
                {"conditionType": "BypassCondition", "pattern": "127.0.0.1"},
                {"conditionType": "BypassCondition", "pattern": "[::1]"},
                {"conditionType": "BypassCondition", "pattern": "localhost"},
                {"conditionType": "BypassCondition", "pattern": "<local>"},
            ],
            "color": "#49b675",
            "fallbackProxy": {"host": "127.0.0.1", "port": 7897, "scheme": "http"},
            "name": "Clash-7897",
            "profileType": "FixedProfile",
            "revision": "1a225de07a6",
        }

    rev = format(int(time.time() * 1000), "x")
    cfg["+Antigravity-18026"] = {
        "bypassList": [
            {"conditionType": "BypassCondition", "pattern": "127.0.0.1"},
            {"conditionType": "BypassCondition", "pattern": "[::1]"},
            {"conditionType": "BypassCondition", "pattern": "localhost"},
            {"conditionType": "BypassCondition", "pattern": "<local>"},
        ],
        "color": "#4285f4",
        "fallbackProxy": {"host": "127.0.0.1", "port": int(active_port), "scheme": "http"},
        "name": "Antigravity-18026",
        "profileType": "FixedProfile",
        "revision": rev,
    }

    # 统一构造前置全谷歌生态规则（复用 launch_antigravity 单一权威源）
    try:
        import launch_antigravity as _la
        g_domains = list(_la.GOOGLE_LOGIN_DOMAINS)
        g_wilds = list(_la.GOOGLE_LOGIN_WILDCARDS)
    except Exception:
        g_domains = list(EDGE_GOOGLE_LOGIN_DOMAINS)
        g_wilds = ["*.google.*", "google.*"]

    rules = []
    seen_patterns = set()
    google_patterns = []
    for w in g_wilds:
        ws = str(w or "").strip().lower()
        # SwitchyOmega HostWildcardCondition 中 *.google.* 已涵盖裸域 google.*，跳过无前导 *. 的重复项
        if ws and (ws.startswith("*.") or ("*." + ws) not in [str(x).strip().lower() for x in g_wilds]):
            google_patterns.append(ws)
    for d in g_domains:
        c = str(d or "").strip().lower().lstrip("*.")
        if c:
            google_patterns.append("*." + c)

    for pat in google_patterns:
        if pat and pat not in seen_patterns:
            seen_patterns.add(pat)
            rules.append({
                "condition": {"conditionType": "HostWildcardCondition", "pattern": pat},
                "profileName": "Antigravity-18026",
            })

    # 追加保留用户原有的非谷歌业务规则
    old_switch = cur.get("+auto switch") if isinstance(cur.get("+auto switch"), dict) else {}
    old_rules = old_switch.get("rules") if isinstance(old_switch.get("rules"), list) else []
    google_roots = {str(d or "").strip().lower().lstrip("*.") for d in g_domains}

    def _is_google_root(root_host):
        if root_host in google_roots or root_host.startswith("google."):
            return True
        for gr in google_roots:
            if root_host.endswith("." + gr):
                return True
        return False

    for r in old_rules:
        if not isinstance(r, dict):
            continue
        cond = r.get("condition") or {}
        pat = str(cond.get("pattern") or "").strip()
        low_pat = pat.lower()
        root = low_pat.lstrip("*.")
        if not pat or low_pat in seen_patterns or _is_google_root(root):
            continue
        pname = str(r.get("profileName") or "direct")
        if fix_dead_10808 and pname == "美区代理":
            pname = "Clash-7897"
        seen_patterns.add(low_pat)
        rules.append({"condition": cond, "profileName": pname})

    cfg["+auto switch"] = {
        "color": old_switch.get("color", "#99dd99"),
        "defaultProfileName": old_switch.get("defaultProfileName", "direct"),
        "name": "auto switch",
        "profileType": "SwitchProfile",
        "revision": rev,
        "rules": rules,
    }

    tmp = dst + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, dst)
    return dst


# ---------------------------------------------------------------------------
# 自检与修复（供面板启动 App、体检及生命周期退出清理调用）
# ---------------------------------------------------------------------------
def verify(proxy=None, require_webview_pac=False, require_system_pac=None):
    """返回 [(检查项, ok:bool, 详情:str), ...]，纯本地、毫秒级。"""
    if require_system_pac is None:
        require_system_pac = require_webview_pac
    result = []
    _, active_port = _active_proxy_info(proxy)
    port_token = "127.0.0.1:%d" % active_port

    _, tun_detail = tun_state()
    result.append(("TUN 共存态", True, tun_detail))

    paths = _pac_paths()
    ready = [
        p for p in paths
        if os.path.isfile(p)
        and (port_token in _read_text(p))
        and ("AGS-MANAGED-WEBVIEW" in _read_text(p))
    ]
    if require_webview_pac:
        result.append(("webview PAC", len(ready) == len(paths) and len(ready) > 0,
                       "%d/%d 处严格就绪（端口 %d）" % (len(ready), len(paths), active_port)))
    else:
        result.append(("webview PAC", True,
                       "%d/%d 已部署（面板启动 App 时按需启用，关闭后自动清理）" % (len(ready), len(paths))))

    sys_ok, sys_detail = system_pac_state(proxy, require_active=bool(require_system_pac))
    result.append(("系统登录 PAC", sys_ok, sys_detail))

    edge_ok, edge_detail = edge_pac_state(proxy)
    result.append(("日常 Edge 洁净", edge_ok, edge_detail))

    om_ok, om_detail, _ = switchy_omega_state(proxy)
    result.append(("SwitchyOmega 协同", om_ok, om_detail))

    hosts_dirty = has_ags_hosts_block()
    result.append(("系统 hosts 洁净", not hosts_dirty,
                   "无旧版死 IP 残留" if not hosts_dirty else "存在旧版 AGS-GOOGLE-FIX 死 IP（建议清理）"))

    return result


def heal(proxy=None, deploy_webview_pac=True, deploy_system_pac=None):
    """完整自愈：按需写 webview PAC + 系统谷歌登录 PAC（不部署时自动清理遗留死 PAC）+ 还原旧 Edge PAC + 清理旧 hosts + 生成 SwitchyOmega 对齐备份。"""
    if deploy_system_pac is None:
        deploy_system_pac = deploy_webview_pac
    fixes = []
    if deploy_webview_pac:
        fixes += heal_pac(proxy)
    if deploy_system_pac:
        fixes += heal_system_pac(proxy)
    else:
        sys_ok, _ = system_pac_state(proxy, require_active=False)
        if not sys_ok:
            ok_s, msg_s = restore_system_pac()
            if ok_s:
                fixes.append("已清理遗留的失效系统登录 PAC（%s）" % msg_s)
            else:
                fixes.append(msg_s)
    ok_edge, msg_edge = restore_edge_pac()
    if ok_edge and "已还原" in msg_edge:
        fixes.append(msg_edge)
    elif not ok_edge:
        fixes.append(msg_edge)
    om_ok, _, _ = switchy_omega_state(proxy)
    if not om_ok:
        try:
            bak = export_switchy_omega_antigravity_bak(proxy=proxy)
            fixes.append("已生成 SwitchyOmega 对齐备份 -> %s（请在 Edge 扩展设置从备份文件恢复）" % bak)
        except Exception as e:
            fixes.append("导出 SwitchyOmega 对齐备份失败: %s" % str(e)[:50])
    fixes += clean_hosts()
    return fixes


def heal_silent(proxy=None, deploy_webview_pac=True, deploy_system_pac=None):
    """启动 App 前精简自愈：保证 webview PAC 与系统谷歌登录 PAC 就绪，并清理旧残留。"""
    if deploy_system_pac is None:
        deploy_system_pac = deploy_webview_pac
    v = verify(proxy, require_webview_pac=deploy_webview_pac, require_system_pac=deploy_system_pac)
    if all(ok for _, ok, _ in v):
        return {"healed": False, "failed": False, "summary": "登录链路防线全部就绪"}
    bad = [name for name, ok, _ in v if not ok]
    fixes = []
    if deploy_webview_pac and any("webview PAC" in b for b in bad):
        fixes += heal_pac(proxy)
    if deploy_system_pac and any("系统登录 PAC" in b for b in bad):
        fixes += heal_system_pac(proxy)
    elif (not deploy_system_pac) and any("系统登录 PAC" in b for b in bad):
        ok_sys, msg_sys = restore_system_pac()
        if ok_sys:
            fixes.append(msg_sys)
    if any("Edge" in b for b in bad):
        ok_edge, msg_edge = restore_edge_pac()
        fixes.append(msg_edge)
    if any("hosts" in b for b in bad):
        fixes += clean_hosts()
    if any("SwitchyOmega" in b for b in bad):
        try:
            if not os.path.isfile(OMEGA_BAK_PATH):
                export_switchy_omega_antigravity_bak(proxy=proxy)
            fixes.append("SwitchyOmega MV3 需导入对齐备份 -> %s" % OMEGA_BAK_PATH)
        except Exception:
            pass
    if not fixes:
        return {"healed": False, "failed": any(("webview PAC" in b or "系统登录 PAC" in b) for b in bad),
                "bad": bad, "summary": "待注意项: %s" % ", ".join(bad)}
    effective = [x for x in fixes if ("就绪" in x or "已还原" in x or "已清理" in x or "热生效" in x)]
    core_bad = any(("webview PAC" in b or "系统登录 PAC" in b) for b in bad)
    return {"healed": bool(effective), "failed": (core_bad and not bool(effective)), "bad": bad,
            "summary": "; ".join(fixes)}


def teardown_runtime_guards():
    """面板关闭（或面板启用的 App 退出）时清理临时注入，确保单独启动 App 与系统代理完全不受影响。"""
    removed_pac = cleanup_pac()
    ok_edge, msg_edge = restore_edge_pac()
    ok_sys, msg_sys = restore_system_pac()
    return {
        "removed_pac": removed_pac,
        "edge_restored": ok_edge,
        "edge_msg": msg_edge,
        "sys_pac_restored": ok_sys,
        "sys_pac_msg": msg_sys,
    }


if __name__ == "__main__":
    import sys
    if "--heal" in sys.argv:
        # CLI 单次执行即退出：不启动会随进程消亡的本地 HTTP PAC 服务，同时自动清理遗留死 PAC
        # 若当前未检测到托管运行的 Antigravity App，不额外写入 webview PAC，避免遗留
        has_ag = False
        try:
            import psutil as _ps
            _pat = r'--proxy-server=(?:["\x27]?)http://127\.0\.0\.1:%d(?:["\x27]?)(?:\s|$)' % PROXY_PORT
            for _p in _ps.process_iter(["name", "cmdline"]):
                if (_p.info.get("name") or "").lower() in ("antigravity.exe", "antigravity ide.exe"):
                    _low = " ".join(_p.info.get("cmdline") or []).lower()
                    if "--type=" not in _low and "--import=" not in _low and re.search(_pat, _low):
                        has_ag = True
                        break
        except Exception:
            pass
        for f in heal(deploy_webview_pac=has_ag, deploy_system_pac=False):
            print(f)
    elif "--export-omega" in sys.argv:
        print(export_switchy_omega_antigravity_bak())
    elif "--teardown" in sys.argv:
        print(teardown_runtime_guards())
    else:
        for name, ok, detail in verify():
            print("[%s] %-24s %s" % ("PASS" if ok else "FAIL", name, detail))
