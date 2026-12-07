# -*- coding: utf-8 -*-
"""account_switcher.py — Antigravity 代理面板账号选择与安全切换库

设计原则：
  1. 复用 agy-minibar 同一份凭据库与本地指针协议，双向同步、绝不建第二套库：
     - 凭据库: ~/.gemini/antigravity/sidecar_data/agy-minibar/accounts.json
     - 配额缓存: ~/.gemini/antigravity/sidecar_data/agy-minibar/live-quota.json
     - 活跃凭据: Windows Credential Manager 'gemini:antigravity'
     - 指针文件: ~/.gemini/google_accounts.json
                 ~/.gemini/antigravity/active-account.json
                 %APPDATA%/Antigravity/app_storage.json
  2. 纯 Python ctypes 直调 advapi32.dll (CredReadW / CredWriteW / CredDeleteW)，
     毫秒级完成、零 PowerShell 弹窗开销；所有写盘均采用原子替换并回读校验。
  3. 严禁把任何 OAuth token 写入日志或外部配置文件。
"""
import ctypes
from ctypes import wintypes
import json
import os
import re
import time

CRED_TARGET = "gemini:antigravity"
CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL_MACHINE = 2
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

# 特殊模式标记：清空当前活跃凭据（先备份当前号），以全新登录页启动 App
NEW_LOGIN_SENTINEL = "__NEW_LOGIN__"


def _home_dir():
    return os.path.expanduser("~")


def _minibar_dir():
    return os.path.join(_home_dir(), ".gemini", "antigravity", "sidecar_data", "agy-minibar")


def accounts_file_path():
    return os.path.join(_minibar_dir(), "accounts.json")


def live_quota_file_path():
    return os.path.join(_minibar_dir(), "live-quota.json")


def google_accounts_path():
    return os.path.join(_home_dir(), ".gemini", "google_accounts.json")


def active_account_path():
    return os.path.join(_home_dir(), ".gemini", "antigravity", "active-account.json")


def app_storage_path():
    appdata = os.environ.get("APPDATA") or os.path.join(_home_dir(), "AppData", "Roaming")
    return os.path.join(appdata, "Antigravity", "app_storage.json")


def is_valid_email(val):
    return bool(val and isinstance(val, str) and _EMAIL_RE.match(val.strip()))


def short_email(email):
    s = str(email or "").strip()
    if "@" in s:
        return s.split("@", 1)[0]
    return s


# ---------------------------------------------------------------------------
# Windows Credential Manager (advapi32.dll) 64/32位安全 ctypes 封装
# ---------------------------------------------------------------------------
class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", _FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


_ADVAPI32 = None


def _get_advapi32():
    global _ADVAPI32
    if _ADVAPI32 is not None:
        return _ADVAPI32
    if os.name != "nt":
        return None
    dll = ctypes.WinDLL("advapi32", use_last_error=True)
    dll.CredReadW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(ctypes.POINTER(_CREDENTIALW)),
    ]
    dll.CredReadW.restype = wintypes.BOOL
    dll.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
    dll.CredWriteW.restype = wintypes.BOOL
    dll.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    dll.CredDeleteW.restype = wintypes.BOOL
    dll.CredFree.argtypes = [ctypes.c_void_p]
    dll.CredFree.restype = None
    _ADVAPI32 = dll
    return dll


def read_win_cred_blob_ex():
    """读取 Windows 凭据管理器中 'gemini:antigravity'。

    返回 (blob_dict_or_None, status)，status 取值：
      - "ok"          : 成功读取到凭据（blob 为解码后的 dict，结构损坏时为 None）
      - "not_found"   : Win32 ERROR_NOT_FOUND (1168)，表示本机真实未登录
      - "unavailable" : 非 Windows 或 advapi32 不可用
      - "error"       : 其他 Win32 读取异常
    """
    dll = _get_advapi32()
    if dll is None:
        return None, "unavailable"
    pcred = ctypes.POINTER(_CREDENTIALW)()
    ok = dll.CredReadW(CRED_TARGET, CRED_TYPE_GENERIC, 0, ctypes.byref(pcred))
    if not ok:
        err = ctypes.get_last_error()
        if err == 1168:  # ERROR_NOT_FOUND
            return None, "not_found"
        return None, "error"
    try:
        cred = pcred.contents
        size = int(cred.CredentialBlobSize or 0)
        if size <= 0 or not cred.CredentialBlob:
            return None, "ok"
        raw = bytes(ctypes.string_at(cred.CredentialBlob, size))
        text = raw.decode("utf-8", errors="ignore").strip()
        s = text.find("{")
        e = text.rfind("}")
        if s == -1 or e <= s:
            return None, "ok"
        obj = json.loads(text[s:e + 1])
        return (obj if isinstance(obj, dict) else None), "ok"
    except Exception:
        return None, "ok"
    finally:
        try:
            dll.CredFree(pcred)
        except Exception:
            pass


def read_win_cred_blob():
    """读取 Windows 凭据管理器中 'gemini:antigravity' 的解码后 dict；不存在返回 None。"""
    blob, _ = read_win_cred_blob_ex()
    return blob


def write_win_cred_blob(blob_dict):
    """原子写入 'gemini:antigravity' 凭据并立即回读校验。返回 (ok:bool, err:str)。"""
    dll = _get_advapi32()
    if dll is None:
        return False, "当前系统不支持 Windows 凭据管理器"
    if not isinstance(blob_dict, dict) or not blob_dict.get("token") or not is_valid_email(blob_dict.get("id_token_email")):
        return False, "目标凭据结构不完整（缺少 token 或邮箱）"
    raw = json.dumps(blob_dict, ensure_ascii=False).encode("utf-8")
    buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
    cred = _CREDENTIALW()
    cred.Flags = 0
    cred.Type = CRED_TYPE_GENERIC
    cred.TargetName = CRED_TARGET
    cred.Comment = "managed by antigravity-proxy-panel"
    cred.CredentialBlobSize = len(raw)
    cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE
    cred.AttributeCount = 0
    cred.Attributes = None
    cred.TargetAlias = None
    cred.UserName = "antigravity"

    ok = dll.CredWriteW(ctypes.byref(cred), 0)
    if not ok:
        return False, "CredWriteW 失败 (Win32 err=%d)" % ctypes.get_last_error()

    # 写完立刻回读校验，杜绝写坏凭据
    check = read_win_cred_blob()
    want = str(blob_dict["id_token_email"]).strip().lower()
    got = str((check or {}).get("id_token_email") or "").strip().lower()
    if got != want:
        return False, "凭据回读校验不一致（期望 %s，实际 %s）" % (want, got or "空")
    return True, "ok"


def delete_win_cred_blob():
    """删除 'gemini:antigravity' 活跃凭据（用于新增账号前清空状态）。返回 (ok:bool, err:str)。"""
    dll = _get_advapi32()
    if dll is None:
        return False, "当前系统不支持 Windows 凭据管理器"
    ok = dll.CredDeleteW(CRED_TARGET, CRED_TYPE_GENERIC, 0)
    if not ok:
        err = ctypes.get_last_error()
        if err == 1168:  # ERROR_NOT_FOUND
            return True, "凭据本就为空"
        return False, "CredDeleteW 失败 (Win32 err=%d)" % err
    return True, "已清空活跃凭据"


# ---------------------------------------------------------------------------
# 账号库、配额推演与四处指针读写
# ---------------------------------------------------------------------------
def _atomic_write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = "%s.tmp.%d.%d" % (path, os.getpid(), int(time.time() * 1000) % 100000)
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        last_err = None
        # Windows 并发共享锁退避重试（免疫 agy-minibar 同毫秒读写碰撞）
        for attempt in range(6):
            try:
                os.replace(tmp, path)
                last_err = None
                break
            except PermissionError as e:
                last_err = e
                time.sleep(0.03 * (attempt + 1))
            except OSError as e:
                if getattr(e, "winerror", None) in (5, 32, 33):
                    last_err = e
                    time.sleep(0.03 * (attempt + 1))
                else:
                    raise
        if last_err is not None:
            raise last_err
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass


def _is_token_valid(token):
    if isinstance(token, str) and len(token) >= 32:
        return True
    if isinstance(token, dict) and isinstance(token.get("access_token"), str) and len(token["access_token"]) >= 20:
        return True
    return False


def load_accounts_library(path=None):
    p = path or accounts_file_path()
    try:
        if not os.path.isfile(p):
            return {"version": 1, "accounts": []}
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("accounts"), list):
            return data
    except Exception:
        pass
    return {"version": 1, "accounts": []}


def upsert_account_record(email, token, auth_method="consumer", writer_id="", path=None):
    if not is_valid_email(email) or not _is_token_valid(token):
        return False
    p = path or accounts_file_path()
    lib = load_accounts_library(p)
    now_ms = int(time.time() * 1000)
    target = email.strip()
    target_low = target.lower()
    hit = None
    for item in lib["accounts"]:
        if isinstance(item, dict) and str(item.get("email") or "").strip().lower() == target_low:
            hit = item
            break
    if hit is not None:
        hit["token"] = token
        hit["auth_method"] = auth_method or hit.get("auth_method") or "consumer"
        hit["writer_id"] = writer_id or hit.get("writer_id") or ""
        hit["savedAt"] = now_ms
    else:
        lib["accounts"].append({
            "email": target,
            "token": token,
            "auth_method": auth_method or "consumer",
            "writer_id": writer_id or "",
            "savedAt": now_ms,
        })
    _atomic_write_json(p, lib)
    return True


def _parse_iso_ms(iso_str):
    if not iso_str or not isinstance(iso_str, str):
        return None
    try:
        from datetime import datetime
        s = iso_str.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return int(datetime.fromisoformat(s).timestamp() * 1000)
    except Exception:
        return None


def read_live_quota_map(path=None):
    """读取 agy-minibar 的 live-quota.json 并执行与状态栏一致的时间窗口自然重置推演。"""
    p = path or live_quota_file_path()
    out = {}
    try:
        if not os.path.isfile(p):
            return out
        with open(p, encoding="utf-8") as f:
            store = json.load(f)
        if not isinstance(store, dict):
            return out
        now_ms = int(time.time() * 1000)
        for k, hit in store.items():
            if not isinstance(hit, dict):
                continue
            at = int(hit.get("at") or 0)
            if at and (now_ms - at > 14 * 86400 * 1000):
                continue
            h5 = hit.get("h5") if isinstance(hit.get("h5"), (int, float)) else None
            wk = hit.get("wk") if isinstance(hit.get("wk"), (int, float)) else None
            h5_reset_ms = _parse_iso_ms(hit.get("h5ResetIso"))
            wk_reset_ms = _parse_iso_ms(hit.get("wkResetIso"))
            if (h5_reset_ms and now_ms >= h5_reset_ms) or (at and now_ms - at >= 5 * 3600 * 1000):
                h5 = 100.0
            if wk_reset_ms and now_ms >= wk_reset_ms:
                wk = 100.0
            out[str(k).strip().lower()] = {"h5": h5, "wk": wk, "at": at}
    except Exception:
        pass
    return out


def get_active_account(use_win_cred=True):
    """获取当前真实活跃账号邮箱。

    在 Windows 上以系统凭据管理器 'gemini:antigravity' 为唯一登录态真相：
    凭据不存在（ERROR_NOT_FOUND）时明确返回空字符串，绝不回退读旧指针文件冒充已登录。
    仅在非 Windows 或 advapi32 不可用时回退至 app_storage.json / google_accounts.json。
    """
    if use_win_cred:
        blob, status = read_win_cred_blob_ex()
        if status == "ok":
            if blob and is_valid_email(blob.get("id_token_email")):
                return str(blob["id_token_email"]).strip()
            return ""
        if status == "not_found":
            return ""
        # status == "unavailable" 或临时读取异常时允许兜底
    try:
        p = app_storage_path()
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
            em = str((data or {}).get("agy.onboarding.lastLoginUsername") or "").strip()
            if is_valid_email(em):
                return em
    except Exception:
        pass
    try:
        p = google_accounts_path()
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as f:
                ga = json.load(f)
            em = str((ga or {}).get("active") or "").strip()
            if is_valid_email(em):
                return em
    except Exception:
        pass
    return ""


def get_account_state_mtime():
    """轻量获取账号相关本地文件 mtime 指纹（用于看门狗 0 开销感知外部切号）。"""
    stamps = []
    for p in (accounts_file_path(), live_quota_file_path(), google_accounts_path(),
              active_account_path(), app_storage_path()):
        try:
            stamps.append(int(os.path.getmtime(p) * 1000) if os.path.isfile(p) else 0)
        except Exception:
            stamps.append(0)
    return tuple(stamps)


def list_accounts(use_win_cred=True):
    """汇总全部已知账号及配额快照，返回 (active_email:str, items:[dict])。

    item 字段: email, short, has_token, is_current, h5, wk
    排序: 当前账号置顶 -> 有 token 的账号按周额度降序 -> 无 token 账号置底。
    """
    active = get_active_account(use_win_cred=use_win_cred)
    active_low = active.lower()
    lib = load_accounts_library()
    quotas = read_live_quota_map()

    token_map = {}
    order_emails = []
    seen = set()

    def _add(em):
        if not is_valid_email(em):
            return
        low = em.strip().lower()
        if low not in seen:
            seen.add(low)
            order_emails.append(em.strip())

    if active:
        _add(active)
    for a in lib.get("accounts", []):
        if isinstance(a, dict) and is_valid_email(a.get("email")):
            em = a["email"].strip()
            _add(em)
            if _is_token_valid(a.get("token")):
                token_map[em.lower()] = a
    try:
        ga_p = google_accounts_path()
        if os.path.isfile(ga_p):
            with open(ga_p, encoding="utf-8") as f:
                ga = json.load(f)
            if isinstance(ga, dict):
                _add(ga.get("active"))
                for old_e in (ga.get("old") or []):
                    _add(old_e)
    except Exception:
        pass

    items = []
    for em in order_emails:
        low = em.lower()
        q = quotas.get(low) or {}
        items.append({
            "email": em,
            "short": short_email(em),
            "has_token": low in token_map,
            "is_current": bool(active_low and low == active_low),
            "h5": q.get("h5"),
            "wk": q.get("wk"),
        })

    items.sort(key=lambda it: (
        0 if it["is_current"] else 1,
        0 if it["has_token"] else 1,
        -(it["wk"] if isinstance(it["wk"], (int, float)) else -1),
        -(it["h5"] if isinstance(it["h5"], (int, float)) else -1),
        it["email"].lower(),
    ))
    return active, items


def sync_local_pointers(target_email, prev_email="",
                        ga_path=None, aa_path=None, app_st_path=None):
    """同步 google_accounts.json、active-account.json 与 app_storage.json。"""
    target = str(target_email or "").strip()
    if not is_valid_email(target):
        return
    t_low = target.lower()

    # 1) ~/.gemini/google_accounts.json
    try:
        gp = ga_path or google_accounts_path()
        ga = {"active": target, "old": []}
        if os.path.isfile(gp):
            try:
                with open(gp, encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    ga = loaded
            except Exception:
                pass
        prev = str(prev_email or ga.get("active") or "").strip()
        old = [e for e in (ga.get("old") if isinstance(ga.get("old"), list) else [])
               if isinstance(e, str) and e.strip().lower() != t_low]
        if is_valid_email(prev) and prev.lower() != t_low and not any(e.lower() == prev.lower() for e in old):
            old.append(prev)
        ga["active"] = target
        ga["old"] = old
        _atomic_write_json(gp, ga)
    except Exception:
        pass

    # 2) ~/.gemini/antigravity/active-account.json
    try:
        ap = aa_path or active_account_path()
        _atomic_write_json(ap, {"email": target, "updatedAt": int(time.time() * 1000)})
    except Exception:
        pass

    # 3) %APPDATA%/Antigravity/app_storage.json
    try:
        sp = app_st_path or app_storage_path()
        if os.path.isfile(sp):
            with open(sp, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                if str(data.get("agy.onboarding.lastLoginUsername") or "").strip().lower() != t_low:
                    data["agy.onboarding.lastLoginUsername"] = target
                    _atomic_write_json(sp, data)
    except Exception:
        pass


def backup_current_win_cred(lib_path=None):
    """安全备份当前 Windows 活跃凭据进 accounts.json。返回当前邮箱或空字符串。"""
    blob = read_win_cred_blob()
    if not blob:
        return ""
    em = str(blob.get("id_token_email") or "").strip()
    tok = blob.get("token")
    if is_valid_email(em) and _is_token_valid(tok):
        upsert_account_record(
            email=em,
            token=tok,
            auth_method=blob.get("auth_method") or "consumer",
            writer_id=blob.get("writer_id") or "",
            path=lib_path,
        )
        return em
    return em if is_valid_email(em) else ""


def switch_account_credentials(target_email):
    """将 Windows 凭据与三处本地指针安全切换至 target_email（不重启进程）。

    返回 (ok:bool, changed:bool, message:str)。
    若目标账号已是当前活跃凭据，则幂等跳过写入（changed=False）。
    """
    target = str(target_email or "").strip()
    if not is_valid_email(target):
        return False, False, "无效邮箱格式: %r" % (target_email,)
    t_low = target.lower()

    # 1. 先检查当前真实 Windows 凭据，如果已经是目标账号则零写入直接放行
    cur_blob = read_win_cred_blob()
    cur_email = str((cur_blob or {}).get("id_token_email") or "").strip()
    if cur_email and cur_email.lower() == t_low and _is_token_valid((cur_blob or {}).get("token")):
        sync_local_pointers(cur_email)
        return True, False, "当前凭据已是 %s（无需切换）" % cur_email

    # 2. 在账号库中查找目标账号的完整凭据
    lib = load_accounts_library()
    rec = None
    for a in lib.get("accounts", []):
        if isinstance(a, dict) and str(a.get("email") or "").strip().lower() == t_low:
            rec = a
            break
    if not rec or not _is_token_valid(rec.get("token")):
        return False, False, "账号 %s 尚未在本地保存 OAuth 凭据，请先选「新增/重新授权账号」完成一次登录" % target

    # 3. 切换前先备份当前活跃凭据，防止丢失 LS 刚刷新的 token
    prev_email = backup_current_win_cred()

    # 4. 写入目标账号凭据并回读校验
    new_blob = {
        "token": rec["token"],
        "auth_method": rec.get("auth_method") or "consumer",
        "id_token_email": rec["email"].strip(),
        "writer_id": rec.get("writer_id") or "",
    }
    ok_w, err_w = write_win_cred_blob(new_blob)
    if not ok_w:
        return False, False, "写入凭据失败: %s" % err_w

    # 5. 同步三处本地指针
    sync_local_pointers(new_blob["id_token_email"], prev_email=prev_email)
    return True, True, "已切换启动账号: %s -> %s" % (prev_email or "未登录", new_blob["id_token_email"])


def prepare_clean_login_launch():
    """准备新增/重新授权登录：强制先备份当前凭据入库，再清空 Windows 活跃凭据与本地活跃指针。

    返回 (ok:bool, message:str)。若当前存在有效凭据但备份失败，则中止清空防止丢号。
    """
    cur_blob = read_win_cred_blob()
    prev_email = ""
    if cur_blob and is_valid_email(cur_blob.get("id_token_email")) and _is_token_valid(cur_blob.get("token")):
        prev_email = str(cur_blob["id_token_email"]).strip()
        try:
            saved = upsert_account_record(
                email=prev_email,
                token=cur_blob["token"],
                auth_method=cur_blob.get("auth_method") or "consumer",
                writer_id=cur_blob.get("writer_id") or "",
            )
            if not saved:
                return False, "备份当前账号 %s 失败，已中止清空以保护原凭据" % prev_email
        except Exception as e:
            return False, "备份当前账号失败（已中止）: %s" % str(e)[:60]

    ok_d, msg_d = delete_win_cred_blob()
    if not ok_d:
        return False, msg_d

    # 同步清空三处本地活跃指针（历史列表保留在 google_accounts.old 中）
    try:
        sp = app_storage_path()
        if os.path.isfile(sp):
            with open(sp, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("agy.onboarding.lastLoginUsername"):
                data.pop("agy.onboarding.lastLoginUsername", None)
                _atomic_write_json(sp, data)
    except Exception:
        pass

    try:
        ap = active_account_path()
        if os.path.isfile(ap):
            _atomic_write_json(ap, {"email": "", "updatedAt": int(time.time() * 1000)})
    except Exception:
        pass

    try:
        gp = google_accounts_path()
        if os.path.isfile(gp):
            with open(gp, encoding="utf-8") as f:
                ga = json.load(f)
            if isinstance(ga, dict):
                old_active = str(ga.get("active") or "").strip()
                old_list = [e for e in (ga.get("old") if isinstance(ga.get("old"), list) else [])
                            if isinstance(e, str) and is_valid_email(e)]
                for cand in (prev_email, old_active):
                    if is_valid_email(cand) and not any(e.lower() == cand.lower() for e in old_list):
                        old_list.append(cand)
                if ga.get("active") != "" or ga.get("old") != old_list:
                    ga["active"] = ""
                    ga["old"] = old_list
                    _atomic_write_json(gp, ga)
    except Exception:
        pass

    note = "已备份 %s 并清空活跃凭据，App 将打开干净登录页" % prev_email if prev_email else "活跃凭据已清空，App 将打开干净登录页"
    return True, note


def find_antigravity_ls_procs():
    """精准查找属于 Antigravity 的 language_server.exe 进程对象列表（绝不误伤其他 IDE）。"""
    matched = []
    try:
        import psutil
        for p in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
            try:
                if (p.info.get("name") or "").lower() != "language_server.exe":
                    continue
                exe = str(p.info.get("exe") or "").lower()
                cmd = " ".join(p.info.get("cmdline") or []).lower()
                if ("antigravity" in exe) or ("antigravity" in cmd):
                    matched.append(p)
            except Exception:
                continue
    except Exception:
        pass
    return matched


def wait_for_no_antigravity_ls(timeout=3.5, force_clean=True):
    """冷切/清空凭据前确保刚关闭窗口遗留的 Antigravity language_server.exe 已彻底退出，
    防止残余 LS 在临终前将旧 token 回写覆盖刚切换的新凭据。返回清理过的残留 PID 列表。
    """
    cleaned = []
    procs = find_antigravity_ls_procs()
    if not procs:
        return cleaned
    deadline = time.time() + max(0.5, float(timeout))
    grace_end = min(deadline, time.time() + 1.8)
    # 1) 先礼貌等待正在正常退出的残余 LS 自行结束
    while time.time() < grace_end:
        procs = find_antigravity_ls_procs()
        if not procs:
            return cleaned
        time.sleep(0.15)
    # 2) 若仍未退完且允许清理，精准终止残留孤儿 LS 并等其完全消失
    procs = find_antigravity_ls_procs()
    if procs and force_clean:
        try:
            import psutil
            for p in procs:
                try:
                    p.terminate()
                    cleaned.append(int(p.pid))
                except Exception:
                    continue
            rem = max(0.3, deadline - time.time())
            psutil.wait_procs(procs, timeout=rem)
        except Exception:
            pass
    return cleaned


def hot_restart_language_servers(target_email=None):
    """运行中热切账号时，精准结束当前 Antigravity 的 language_server.exe，
    等待其彻底退出后再补写一次凭据与指针（彻底防临终回写）。

    宿主 Antigravity 会在 ~2 秒内自动拉起携带目标账号凭据的新 LS。
    返回 killed_pids: [int]。
    """
    killed = []
    procs = find_antigravity_ls_procs()
    if procs:
        try:
            import psutil
            for p in procs:
                try:
                    p.terminate()
                    killed.append(int(p.pid))
                except Exception:
                    continue
            # 等待旧 LS 真正退出后再补写凭据，杜绝固定 sleep 过短导致临终回写逃逸
            _gone, alive = psutil.wait_procs(procs, timeout=2.5)
            for p in alive:
                try:
                    p.kill()
                except Exception:
                    continue
            if alive:
                psutil.wait_procs(alive, timeout=0.8)
        except Exception:
            pass

    # 旧 LS 完全退出后补写一次凭据并重同步三处指针（best-effort）
    if target_email and is_valid_email(target_email):
        try:
            lib = load_accounts_library()
            t_low = target_email.strip().lower()
            rec = next((a for a in lib.get("accounts", [])
                        if isinstance(a, dict) and str(a.get("email") or "").strip().lower() == t_low), None)
            if rec and _is_token_valid(rec.get("token")):
                write_win_cred_blob({
                    "token": rec["token"],
                    "auth_method": rec.get("auth_method") or "consumer",
                    "id_token_email": rec["email"].strip(),
                    "writer_id": rec.get("writer_id") or "",
                })
                sync_local_pointers(rec["email"].strip())
        except Exception:
            pass
    return killed


def verify_account_alignment(auto_heal=False):
    """检查 Windows 活跃凭据与三处本地指针（google_accounts / active-account / app_storage）是否一致。

    返回 (ok:bool, detail:str, healed:bool)。
    """
    blob, st = read_win_cred_blob_ex()
    if st == "not_found":
        return True, "当前处于未登录态（Windows 活跃凭据为空）", False
    if st != "ok" or not blob:
        return True, "Windows 凭据状态=%s（跳过对齐检查）" % st, False

    cred_em = str(blob.get("id_token_email") or "").strip()
    if not is_valid_email(cred_em):
        return False, "Windows 凭据邮箱字段异常", False
    c_low = cred_em.lower()

    drifts = []
    try:
        gp = google_accounts_path()
        if os.path.isfile(gp):
            with open(gp, encoding="utf-8") as f:
                ga = json.load(f)
            g_em = str((ga or {}).get("active") or "").strip()
            if g_em.lower() != c_low:
                drifts.append("google_accounts=%s" % (g_em or "空"))
    except Exception:
        pass

    try:
        ap = active_account_path()
        if os.path.isfile(ap):
            with open(ap, encoding="utf-8") as f:
                aa = json.load(f)
            a_em = str((aa or {}).get("email") or "").strip()
            if a_em.lower() != c_low:
                drifts.append("active-account=%s" % (a_em or "空"))
    except Exception:
        pass

    try:
        sp = app_storage_path()
        if os.path.isfile(sp):
            with open(sp, encoding="utf-8") as f:
                ast = json.load(f)
            s_em = str((ast or {}).get("agy.onboarding.lastLoginUsername") or "").strip()
            if s_em and s_em.lower() != c_low:
                drifts.append("app_storage=%s" % s_em)
    except Exception:
        pass

    if not drifts:
        return True, "四处一致 (%s)" % cred_em, False
    if auto_heal:
        sync_local_pointers(cred_em)
        return True, "已将偏离指针 (%s) 自动对齐至 %s" % (", ".join(drifts), cred_em), True
    return False, "指针偏离: WinCred=%s，但 %s" % (cred_em, ", ".join(drifts)), False
