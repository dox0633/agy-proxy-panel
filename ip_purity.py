# -*- coding: utf-8 -*-
"""ip_purity.py — 面向 Antigravity/Google 服务的 IP 纯净度评估

设计背景（2026-11-17 实测 + GitHub issue #1155 复盘）：
  Antigravity 的 Agent 执行走 Google Cloud Code 后端（daily-cloudcode-pa /
  aicode.googleapis.com），该后端使用 **Google 私有 IP 地理库** 判定出口地区。
  实测证据：
    - 198.51.100.10 (Cogent/NetLab)  -> Agent 可用（有 ResponseID）
    - 203.0.113.20 (NTT)            -> Agent 被拒（400 FAILED_PRECONDITION ×7 + 403）
    - 192.0.2.30   (Google Cloud)   -> Agent 可用
  三者在 ip-api 上全部显示 US，旧版 purity_of() 全部给 100 分 —— 无法区分。

所以纯净度必须分层，不能只按「机房/住宅」判：

  L1 硬否决（hard reject）  已知被 Google 拒绝的 IP /24、ASN
  L2 强信任（trusted）      Google 自家 ASN（AS396982 等）、已被实测通过的 IP
  L3 网络可用（net_ok）     能连 Google generate_204，但未验证 Agent 层
  L4 未知（unknown）        两样都没测过

对外输出两个独立分数，不混成一个：
  - network_score : 网络可达性（延迟、丢包、Google 连通）
  - agent_score   : Agent 可用性（是否能跑通 streamGenerateContent）

用法：
    from ip_purity import evaluate_ip, load_knowledge, record_result
    load_knowledge()                       # 载入本地知识库
    r = evaluate_ip("203.0.113.20", geo) # 评估
    record_result(ip, "AGENT_BLOCK")       # 记录实测结果，持久化
"""
import json
import os
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
KB_PATH = os.path.join(_HERE, "ip_knowledge.json")
_lock = threading.RLock()

# ---------------------------------------------------------------------------
# 静态知识（可随实测不断补充）
# ---------------------------------------------------------------------------

# Google 自家 ASN —— 对 Google 服务零风控，最高信任
GOOGLE_ASN = {"AS396982", "AS15169", "AS19527", "AS36040"}

# 历史已知被 Google 拒绝的 ASN（机房转售商常见段，Agent 层易被拒）
SUSPECT_ASN = {"AS2914"}   # NTT：实测 203.0.113.20 被拒

# 机房/托管关键词（网络层扣分，但不等于 Agent 不可用）
DATACENTER_KW = ("ovh", "hetzner", "digitalocean", "choopa", "vultr", "linode",
                 "aws", "amazon", "azure", "alibaba", "tencent", "bandwagon",
                 "1gservers", "reliablesite", "1337 services", "m247",
                 "datacamp", "hosting", "1337")

# ---------------------------------------------------------------------------
# 知识库：记录实测结论，避免重复测试
# ---------------------------------------------------------------------------

_KB = {"agent_pass": [], "agent_block": [], "asn_pass": [], "asn_block": [],
       "notes": {}}
_KB_LOADED = False


def load_knowledge(force=False):
    """载入本地知识库。幂等，可重复调用（线程安全）。"""
    global _KB, _KB_LOADED
    with _lock:
        if _KB_LOADED and not force:
            return _KB
        try:
            with open(KB_PATH, "r", encoding="utf-8") as f:
                _KB = json.load(f)
            for k in ("agent_pass", "agent_block", "asn_pass", "asn_block"):
                _KB.setdefault(k, [])
            _KB.setdefault("notes", {})
        except Exception:
            pass
        _KB_LOADED = True
        return _KB


def save_knowledge():
    try:
        with _lock:
            tmp = KB_PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(_KB, f, ensure_ascii=False, indent=1)
            os.replace(tmp, KB_PATH)
    except Exception:
        pass


def _net24(ip):
    """取 /24 网段键，容忍同一网段内 IP 漂移"""
    try:
        parts = str(ip).split(".")
        if len(parts) == 4:
            return "%s.%s.%s" % (parts[0], parts[1], parts[2])
    except Exception:
        pass
    return None


def record_result(ip, verdict, note=""):
    """记录一次实测结论（线程安全）。

    verdict: "AGENT_PASS" / "AGENT_BLOCK" / "NET_OK" / "NET_FAIL"
    """
    with _lock:
        load_knowledge()
        n24 = _net24(ip)
        if verdict == "AGENT_PASS":
            if ip not in _KB["agent_pass"]:
                _KB["agent_pass"].append(ip)
            if n24 and n24 not in _KB["agent_pass"]:
                _KB["agent_pass"].append(n24)
        elif verdict == "AGENT_BLOCK":
            if ip not in _KB["agent_block"]:
                _KB["agent_block"].append(ip)
            if n24 and n24 not in _KB["agent_block"]:
                _KB["agent_block"].append(n24)
        if note:
            _KB["notes"][ip] = note
        save_knowledge()
        return _KB


def is_known_bad(ip):
    """该 IP（或其 /24）是否已被实测判为 Agent 不可用"""
    with _lock:
        load_knowledge()
        n24 = _net24(ip)
        return (ip in _KB["agent_block"]) or (n24 and n24 in _KB["agent_block"])


def is_known_good(ip):
    """该 IP（或其 /24）是否已被实测判为 Agent 可用"""
    with _lock:
        load_knowledge()
        n24 = _net24(ip)
        return (ip in _KB["agent_pass"]) or (n24 and n24 in _KB["agent_pass"])


# ---------------------------------------------------------------------------
# 评估
# ---------------------------------------------------------------------------

def evaluate_ip(ip, geo, agent_verified=None):
    """评估单个出口 IP。

    ip   : 出口 IP
    geo  : ip-api 返回的 dict（含 org/isp/as/hosting/proxy/mobile）
    agent_verified : None=未知 / True=已验证 Agent 可用 / False=已验证被拒

    返回 dict:
      tier         : "trusted" | "net_ok" | "unknown" | "suspect" | "blocked"
      network_score: 0-100  网络可达性
      agent_score  : 0-100  Agent 可用性（None 表示未知）
      label        : 中文标签
      reasons      : [扣分/加分理由]
    """
    org = (geo.get("org") or geo.get("isp") or "")
    asn = (geo.get("as") or "").split()[0] if geo.get("as") else ""
    reasons = []
    load_knowledge()   # 确保知识库已加载（幂等）

    # ---------- 网络分 ----------
    # 注意：网络分衡量的是「IP 商业类型」，与 Google 是否认可无关。
    # Google 自家出口(AS396982)虽属机房，但对 Google 服务零风控，
    # 故网络分不因「机房」重罚（否则会和 Agent 可用性自相矛盾）。
    net = 100
    if asn in GOOGLE_ASN or "google" in org.lower():
        net = 88
        reasons.append("Google 原生出口，不按机房重罚")
    else:
        if geo.get("hosting"):
            net -= 25; reasons.append("hosting 标记 -25")
        if geo.get("proxy"):
            net -= 30; reasons.append("proxy 标记 -30")
        if any(k in org.lower() for k in DATACENTER_KW):
            net = min(net, 55); reasons.append("机房/托管段 (网络分封顶 55)")
        if geo.get("mobile"):
            net = max(net, 85); reasons.append("移动网络 +")
    net = max(0, min(100, net))

    # ---------- Agent 分 ----------
    agent = None
    tier = "unknown"
    label = "未验证"

    # 1) 本地知识库优先（实测过的最可信；快照保护防并发读写）
    with _lock:
        load_knowledge()
        kb_block = set(_KB["agent_block"])
        kb_pass = set(_KB["agent_pass"])
    n24 = _net24(ip)
    if agent_verified is False:
        agent = 0
        tier = "blocked"
        label = "已被 Google 拒绝"
        reasons.append("本次实测：Agent 层被 Google 拒")
    elif agent_verified is True:
        agent = 95
        tier = "trusted"
        label = "已验证 Agent 可用"
        reasons.append("本次实测：Agent 请求成功")
    # 精确 IP 命中知识库 -> 可直接采信
    elif ip in kb_block:
        agent = 0
        tier = "blocked"
        label = "已被 Google 拒绝"
        reasons.append("知识库：该 IP 被 Google 拒")
    elif ip in kb_pass:
        agent = 95
        tier = "trusted"
        label = "已验证 Agent 可用"
        reasons.append("知识库：该 IP 实测通过")
    # 仅 /24 网段命中 -> 置信度降低，标注为「同段」而非「已验证」
    elif n24 and n24 in kb_block:
        agent = 10
        tier = "blocked"
        label = "同网段被拒"
        reasons.append("知识库：同 /24 网段有被拒记录（未测本 IP）")
    elif n24 and n24 in kb_pass:
        agent = 60
        tier = "probable"
        label = "同网段可用(未测本IP)"
        reasons.append("知识库：同 /24 网段有通过记录（未测本 IP）")
    # 2) Google 自家 ASN
    elif asn in GOOGLE_ASN or "google" in org.lower():
        agent = 90
        tier = "trusted"
        label = "Google 原生出口"
        reasons.append("%s 为 Google 自家 ASN，零风控" % (asn or "Google"))
    # 3) 可疑 ASN
    elif asn in SUSPECT_ASN:
        agent = 30
        tier = "suspect"
        label = "同段曾遭拒"
        reasons.append("%s 有被拒记录，Agent 层风险高" % asn)
    # 4) 网络通过但未测 Agent
    else:
        agent = None
        tier = "net_ok"
        label = "网络可用(Agent未验证)"
        reasons.append("仅验证网络可达，Agent 层需实测")

    return {
        "ip": ip,
        "tier": tier,
        "network_score": net,
        "agent_score": agent,
        "label": label,
        "reasons": reasons,
        "org": org,
        "asn": asn,
    }


def rank_key(result):
    """排序键：Agent 分优先，其次网络分。未知(agent=None)排在已否决之上、已信任之下。"""
    a = result.get("agent_score")
    a_key = 50 if a is None else a
    return (a_key, result.get("network_score") or 0)


# tier 排序权重（面板/推荐共用）：越小越靠前
TIER_ORDER = {"trusted": 0, "probable": 1, "net_ok": 2,
              "unknown": 3, "suspect": 4, "blocked": 5}


if __name__ == "__main__":
    # 自检：用实测过的三个 IP 验证分层是否正确
    cases = [
        ("192.0.2.30", {"org": "Google Cloud (us-central1)", "as": "AS396982 Google LLC"}, "期望 trusted"),
        ("198.51.100.10", {"org": "NetLab", "as": "AS174 Cogent"}, "期望 net_ok/已记录通过"),
        ("203.0.113.20", {"org": "NTT Communications", "as": "AS2914 NTT"}, "期望 blocked"),
    ]
    load_knowledge()
    for ip, geo, want in cases:
        r = evaluate_ip(ip, geo)
        print("%-16s tier=%-8s net=%-3s agent=%-4s %-22s | %s"
              % (ip, r["tier"], r["network_score"], r["agent_score"], r["label"], want))
    print("\n知识库:", json.dumps(_KB, ensure_ascii=False)[:300])
