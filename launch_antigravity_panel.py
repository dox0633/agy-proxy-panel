# -*- coding: utf-8 -*-
"""launch_antigravity_panel.py — Antigravity 代理控制面板 (CustomTkinter iOS 风格, 无控制台)
设计规范 v6（iOS/HIG 风格）:
  - CustomTkinter 5.2.2（GitHub 13.6k 星, Python iOS 风 UI 事实标准）
  - 圆角卡片 + 圆角按钮 + 系统蓝 #0A84FF (iOS Dark accent) + iOS 系统色板
  - 无边框窗口（保留自绘拖拽/最小化/托盘）
  - 记住上次节点（default_node, 启动自动恢复）
用法: pythonw launch_antigravity_panel.py
      python launch_antigravity_panel.py --selftest
"""
import json, os, re, subprocess, sys, threading, time
import tkinter as tk
import customtkinter as ctk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from launch_antigravity import (api, test_current_exit, find_main_group,
                                order_key, system_proxy_state, find_apps, proxy_url,
                                verge_running, launch_verge,
                                NF_ACC6_PORT, SCAN_PORT, SCAN_GROUP, GROUP_TYPES,
                                ensure_scan_runtime, NO_PROXY_VALUE,
                                RELOAD_LOCK, read_binding, reconcile_listener_bindings,
                                resolve_egress, require_egress, preflight,
                                find_runtime_config, read_listeners,
                                ensure_listener_alive, bind_listener_to_node,
                                egress_invariant, launch_auth_browser,
                                build_ag_launch_args, build_ag_launch_env,
                                close_port_connections, hot_reload_config,
                                preserve_live_tun, reconcile_runtime_listeners,
                                runtime_drift_reason, find_unproxied_antigravity_pids,
                                _snapshot_main_group_choice, _restore_main_group_choice,
                                invalidate_main_group_cache)
import proxy_panel_extras as extras
import ip_purity   # 双维度纯净度：网络分 + Agent 可用性
import login_guard   # 登录链路守卫（按需 webview PAC + Edge 备份托管 + 分身冲突检测）
import node_view as nv   # 节点芯片网格 + 当前使用中卡片
import account_switcher   # 账号选择与安全切换（可选兼容 agy-minibar 凭据库，默认延续上次退出账号）

STATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "panel_state.json")

# ---------------------------------------------------------------------------
# 节点优选策略
#
# 默认按「人工验证状态 + 连通洁净度 + 出口纯净度」综合打分推荐节点。
# 高级用户可通过环境变量 AGS_PREFERRED_NODES（逗号分隔节点名/关键字）为自定义优先节点加权。
# ---------------------------------------------------------------------------
PREFERRED_BONUS = {
    kw.strip(): 10.0
    for kw in os.environ.get("AGS_PREFERRED_NODES", "").split(",")
    if kw.strip()
}


def node_preference_bonus(name):
    """返回节点的自定义优选加权分（默认 0.0，除非设置了 AGS_PREFERRED_NODES）。"""
    for kw, bonus in PREFERRED_BONUS.items():
        if kw in (name or ""):
            return bonus
    return 0.0

# ============ 深石墨色板（与 node_view 保持一致） ============
BG        = "#0B0B0E"    # 主窗口深底
HEADER    = "#101014"    # 顶部合一栏与底栏
CARD      = "#151519"    # 面板卡片底
CARD2     = "#242429"    # 次级按钮与控件底
SEP       = "#26262D"    # 细分割线
LABEL     = "#FFFFFF"    # 主文字
LABEL_2   = "#8E8E93"    # 次文字
BLUE      = "#0A84FF"    # 主交互蓝
GREEN     = "#30D158"    # 使用中/可用绿
RED       = "#FF453A"    # 断联/失败红
YELLOW    = "#FFD60A"    # 警告/可用黄
HOVER     = "#32323A"

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")   # 内置 blue 主题基调, 具体色手动覆盖

FONT      = ("Microsoft YaHei UI", 13)
FONT_B    = ("Microsoft YaHei UI", 13, "bold")
FONT_T    = ("Microsoft YaHei UI", 17, "bold")
FONT_S    = ("Microsoft YaHei UI", 12)
FONT_M    = ("Cascadia Code", 12)
FONT_MS   = ("Cascadia Code", 11)

def load_state():
    try:
        with open(STATE_PATH, encoding="utf-8") as f:
            s = json.load(f)
    except Exception:
        s = {}
    if not isinstance(s, dict):
        s = {}
    s.setdefault("verified", [])
    s.setdefault("last_scan", {})
    s.setdefault("default_node", None)
    s.setdefault("muse_node", None)
    s.setdefault("muse_extra_domains", [])
    s.setdefault("proxy_on", True)
    return s

_STATE_LOCK = threading.RLock()

def save_state(s, disk_node_wins=True):
    """原子写入状态文件。

    disk_node_wins=True 时保护磁盘上的手工 default_node / muse_node 不被内存旧副本覆盖；
    用户通过面板显式切换节点时传 disk_node_wins=False 才将新节点落盘。
    """
    with _STATE_LOCK:
        snap = dict(s)
        if disk_node_wins:
            try:
                if os.path.exists(STATE_PATH):
                    with open(STATE_PATH, encoding="utf-8") as f:
                        disk = json.load(f)
                    for key in ("default_node", "muse_node"):
                        d_disk = disk.get(key)
                        if d_disk and d_disk != snap.get(key):
                            snap[key] = d_disk
            except Exception:
                pass
        payload = json.dumps(snap, ensure_ascii=False, indent=1)
        tmp = STATE_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(payload)
        os.replace(tmp, STATE_PATH)

def tun_state():
    try:
        return bool((api("GET", "/configs").get("tun") or {}).get("enable"))
    except Exception:
        return None

def isolation_text(egress=None):
    """三态看板（AGS-SPEC C4 / GAP-15 整改）。

    ① 隔离态      : TUN 关、系统代理关              -> 隔离正常 ✓
    ② 机主接管全局: TUN 或系统代理为开（机主自己开）  -> 中性提示 + 标明目标程序仍走哪里
    ③ 未知        : 探测不到                        -> 未知，不臆测

    ② 不是故障，不得用告警措辞或告警色（C1.1②）。
    """
    tun = tun_state()
    sp_en, _ = system_proxy_state()
    if tun is None or sp_en is None:
        return "未知（读不到全局状态）"
    parts = []
    if tun:
        parts.append("TUN")
    if sp_en:
        parts.append("系统代理")
    if parts:
        try:
            eg = egress or resolve_egress(prefer_port=NF_ACC6_PORT, strict_port=True)
            tgt = eg.get("proxy") if eg.get("ok") else "18026 未就绪"
        except Exception:
            tgt = "未就绪"
        return "机主接管全局（%s）｜AG 仍锁定 %s" % ("+".join(parts), tgt)
    return "隔离正常 ✓"


def _has_proxied_ag_running():
    """检测本机是否仍有通过面板代理（18026）运行的 Antigravity 主进程。"""
    try:
        import psutil as _ps
        pat = r'--proxy-server=(?:["\x27]?)http://127\.0\.0\.1:%d(?:["\x27]?)(?:\s|$)' % NF_ACC6_PORT
        for p in _ps.process_iter(["name", "cmdline"]):
            try:
                nm = (p.info.get("name") or "").lower()
                if nm not in ("antigravity.exe", "antigravity ide.exe"):
                    continue
                low = " ".join(p.info.get("cmdline") or []).lower()
                if "--type=" in low or "--import=" in low:
                    continue
                if re.search(pat, low):
                    return True
            except Exception:
                continue
    except Exception:
        pass
    return False


class _MenuProxy:
    """将 tk.Menu 单条命令包装为支持 .configure(state=...) 的轻量代理，兼容后端任务禁用逻辑。"""
    def __init__(self, menu, index):
        self._menu = menu
        self._index = index

    def configure(self, **kw):
        if "state" in kw:
            try:
                self._menu.entryconfig(self._index, state=kw["state"])
            except Exception:
                pass


class Panel(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Antigravity 代理面板")
        self.geometry("960x520")
        self.minsize(900, 460)
        self.configure(fg_color=BG)
        self.overrideredirect(True)
        self._drag_x = 0
        self._drag_y = 0

        self.state_data = load_state()
        self.state_data["proxy_on"] = True
        self.group = None
        self.nodes = []
        self._all_group_nodes = []
        self.scanning = False
        self.env_ok = False
        self.current_node = None
        self.ag_node = self.state_data.get("default_node")
        self.node_scope = "us"   # "us" (仅美区) | "all" (全量节点)
        self._sel_node = None    # 节点卡片当前选中/右键的节点名
        self.ag_usage = {}       # 18026 实时使用快照 {count, node, up, down}
        self.dead_nodes = set()  # mihomo 最近一次延迟测试失败的节点
        self._ag_exit_down = False
        self._ag_last_active = 0.0
        self._conn_prev = None   # 上次抓到的 {conn_id: (up, down)} 用于算实时速率
        self._conn_prev_ts = 0.0
        self._pulse_phase = False
        self._active_state = "none"
        self._log_open = False
        self._prog_visible = False
        self._prog_hide_job = None
        self._tray_cache = {}
        self._tray_sig = None
        self.apps = find_apps()
        self._refresh_timer = None
        self._last_env_recover = 0.0
        self._last_auto_reconcile = 0.0
        self._last_edge_pac_log = 0.0
        self._last_edge_conflict_msg = ""
        self._last_unproxied_pids = ()
        self._selftest = ("--selftest" in sys.argv)
        self._last_inet_proxy_sig = None
        self._managed_ag_launched = _has_proxied_ag_running()
        self._acct_active = ""          # 本机当前真实/上次退出账号
        self._acct_selected = ""        # 顶栏选中的目标启动账号（默认紧跟 _acct_active）
        self._acct_user_picked = False  # 仅当用户主动改选了非当前账号时为 True
        self._acct_items = []           # account_switcher.list_accounts() 快照
        self._acct_mtime = None         # 本地账号状态文件 mtime 指纹
        self._acct_last_sync = 0.0      # 上次全量读取 Windows 凭据的时间戳

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._really_quit)
        self.after(300, self.refresh_status)
        self.after(700, self._pulse_tick)
        # 启动时异步清理可能遗留的日常 Edge 强制 PAC（及无面板 App 运行时残留的 webview PAC）
        self.after(500, lambda: threading.Thread(target=self._startup_guard_cleanup, daemon=True).start())
        # P2（2026-11-21）：restore 的 mihomo API 调用挪出 UI 线程——
        # 首次 find_pipe 要拉 PowerShell（0.5-2s），UI 线程直调会卡启动画面
        self.after(900, lambda: threading.Thread(target=self.restore_last_node,
                                                 daemon=True).start())
        self.after(1500, self._first_run_guide)
        self._icon = None
        self._setup_tray()

    def _startup_guard_cleanup(self):
        """冷启动自检：清理日常 Edge 旧版残留 PAC；按托管 App 状态对齐系统谷歌 PAC，并检查 SwitchyOmega MV3 冲突。"""
        if getattr(self, "_selftest", False):
            return
        try:
            ok_e, msg_e = login_guard.restore_edge_pac()
            if ok_e and "已还原" in msg_e:
                self.after(0, lambda m=msg_e: self._log_colored("[清理] %s（日常 Edge 不再受面板 PAC 影响）" % m, GREEN))
            if _has_proxied_ag_running():
                inet = login_guard._read_inet_settings()
                self._last_inet_proxy_sig = (inet["proxy_enable"], inet["proxy_server"])
                sys_fixes = login_guard.heal_system_pac()
                for fx in sys_fixes:
                    self.after(0, lambda m=fx: self._log_colored("[登录PAC] %s" % m, GREEN))
            else:
                ok_s, msg_s = login_guard.restore_system_pac()
                if ok_s and "已还原" in msg_s:
                    self.after(0, lambda m=msg_s: self._log_colored("[清理] %s" % m, LABEL_2))
                removed = login_guard.cleanup_pac()
                if removed:
                    self.after(0, lambda r=removed: self._log_colored(
                        "[清理] 已清理 %d 处遗留的临时 webview PAC（单独启动 App 不受影响）" % r, LABEL_2))
            om_ok, om_detail, _ = login_guard.switchy_omega_state()
            if not om_ok:
                try:
                    bak = login_guard.export_switchy_omega_antigravity_bak()
                    self.after(0, lambda d=om_detail, b=bak: self._log_colored(
                        "[提示] %s（已备好对齐配置 %s，在 Edge 扩展点导入即可生效）" % (d, b), YELLOW))
                except Exception:
                    self.after(0, lambda d=om_detail: self._log_colored("[提示] %s" % d, YELLOW))
        except Exception:
            pass

    # ---------- iOS 组件工厂 ----------
    def _card(self, parent, fg=CARD, corner=14):
        c = ctk.CTkFrame(parent, fg_color=fg, corner_radius=corner, border_width=0)
        return c

    def _btn(self, parent, text, cmd, kind="secondary", width=120, height=34):
        """iOS 按钮: filled(蓝) / green / red / gray(secondary)"""
        colors = {"filled": (BLUE, HOVER), "green": (GREEN, HOVER),
                  "red": ("#D93036", "#f0616b"), "secondary": (CARD2, HOVER)}
        fg = BG if kind in ("green", "red") else LABEL
        b = ctk.CTkButton(parent, text=text, command=cmd, width=width, height=height,
                          corner_radius=10, font=FONT_B if kind != "secondary" else FONT,
                          fg_color=colors[kind][0], hover_color=colors[kind][1],
                          text_color=fg, text_color_disabled=fg, border_width=0)
        return b

    def _pill(self, parent, textvar, fg=LABEL_2):
        """iOS 胶囊状态标签"""
        return ctk.CTkLabel(parent, textvariable=textvar, font=FONT, text_color=fg)

    # ---------- UI ----------
    def _build_ui(self):
        PAD = 16

        # ===== 1. 合一极简顶栏（标题 + 实时状态胶囊 ｜ 启动 App + 授权浏览器 + 维护▾ + 窗控） =====
        bar = ctk.CTkFrame(self, fg_color=HEADER, height=52, corner_radius=0)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        ctk.CTkFrame(self, height=1, fg_color=SEP, corner_radius=0).pack(fill="x")

        # 左侧品牌标题 + 实时状态胶囊
        left_bar = ctk.CTkFrame(bar, fg_color="transparent")
        left_bar.pack(side="left", fill="y", padx=(PAD, 0))
        self.brand_lbl = ctk.CTkLabel(left_bar, text="Antigravity 代理面板",
                                      font=("Microsoft YaHei UI", 15, "bold"), text_color=LABEL)
        self.brand_lbl.pack(side="left")

        self.top_pill = ctk.CTkLabel(
            left_bar, text="  ○ 待检测  ", height=22, corner_radius=11,
            font=("Microsoft YaHei UI", 11, "bold"), text_color=LABEL_2, fg_color=CARD2)
        self.top_pill.pack(side="left", padx=(12, 0))

        # 右侧窗控（先 pack 靠最右）
        winctl = ctk.CTkFrame(bar, fg_color="transparent")
        winctl.pack(side="right", padx=(6, 4), fill="y")
        self.btn_min = tk.Label(winctl, text="─", font=("Segoe UI", 11), fg=LABEL_2, bg=HEADER,
                                width=5, height=1, cursor="hand2")
        self.btn_min.pack(side="left", fill="y")
        self.btn_min.bind("<Button-1>", lambda e: self._to_tray())
        self.btn_min.bind("<Enter>", lambda e: self.btn_min.configure(fg=LABEL, bg=CARD2))
        self.btn_min.bind("<Leave>", lambda e: self.btn_min.configure(fg=LABEL_2, bg=HEADER))
        self.btn_close = tk.Label(winctl, text="✕", font=("Segoe UI", 11), fg=LABEL_2, bg=HEADER,
                                  width=5, height=1, cursor="hand2")
        self.btn_close.pack(side="left", fill="y")
        self.btn_close.bind("<Button-1>", lambda e: self._to_tray())
        self.btn_close.bind("<Enter>", lambda e: self.btn_close.configure(fg=LABEL, bg=RED))
        self.btn_close.bind("<Leave>", lambda e: self.btn_close.configure(fg=LABEL_2, bg=HEADER))

        # 顶栏核心动作（账号选择胶囊 + 启动 App + 授权浏览器 + 维护下拉菜单）
        act_bar = ctk.CTkFrame(bar, fg_color="transparent")
        act_bar.pack(side="right", padx=(0, 6))
        self.btn_acct = ctk.CTkButton(
            act_bar, text="👤 读取中 ▾", command=self._open_acct_menu, width=138, height=30,
            corner_radius=8, font=("Microsoft YaHei UI", 12),
            fg_color=CARD2, hover_color=HOVER, text_color="#D1D1D6",
            border_width=1, border_color="#32323A")
        self.btn_acct.pack(side="left", padx=(0, 6))

        self.btn_app = ctk.CTkButton(
            act_bar, text="▶ 启动 App", command=self.launch_app, width=108, height=30,
            corner_radius=8, font=("Microsoft YaHei UI", 12, "bold"),
            fg_color=GREEN, hover_color="#43DF69", text_color="#06160B",
            text_color_disabled="#1C3D26", border_width=0)
        self.btn_app.pack(side="left", padx=(0, 6))

        self.btn_auth = ctk.CTkButton(
            act_bar, text="授权浏览器", command=self.launch_auth_browser_ui, width=88, height=30,
            corner_radius=8, font=("Microsoft YaHei UI", 12),
            fg_color=CARD2, hover_color=HOVER, text_color=LABEL,
            border_width=1, border_color="#32323A")
        self.btn_auth.pack(side="left", padx=(0, 6))

        self.btn_tools = ctk.CTkButton(
            act_bar, text="维护 ▾", command=self._open_tools_menu, width=68, height=30,
            corner_radius=8, font=("Microsoft YaHei UI", 12),
            fg_color=CARD2, hover_color=HOVER, text_color="#D1D1D6",
            border_width=1, border_color="#32323A")
        self.btn_tools.pack(side="left")

        # 账号选择下拉菜单（每次打开动态填充账号列表与最新 5H/周配额）
        self._acct_menu = tk.Menu(self, tearoff=0, bg="#1E1E24", fg=LABEL,
                                  activebackground=BLUE, activeforeground=LABEL,
                                  disabledforeground="#5E5E66", relief="flat", bd=1,
                                  font=("Microsoft YaHei UI", 11))

        # 维护下拉菜单（低频工具收拢，并暴露 _MenuProxy 保持后端禁用/启用逻辑兼容）
        self._tools_menu = tk.Menu(self, tearoff=0, bg="#1E1E24", fg=LABEL,
                                   activebackground=BLUE, activeforeground=LABEL,
                                   disabledforeground="#5E5E66", relief="flat", bd=1,
                                   font=("Microsoft YaHei UI", 11))
        self._tools_menu.add_command(label="  环境检测（连通与 Gemini）", command=self.on_env_check)
        self._tools_menu.add_command(label="  扫描节点（逐个实测可用性）", command=self.on_scan)
        self._tools_menu.add_command(label="  体检修复（Verge / 18026 / 登录链路）", command=self.on_doctor)
        self.btn_env = _MenuProxy(self._tools_menu, 0)
        self.btn_scan = _MenuProxy(self._tools_menu, 1)
        self.btn_doctor = _MenuProxy(self._tools_menu, 2)

        # 顶栏空白区域及标题支持拖拽窗口
        for drag_w in (bar, left_bar, self.brand_lbl, self.top_pill):
            drag_w.bind("<Button-1>", self._drag_start, add="+")
            drag_w.bind("<B1-Motion>", self._drag_move, add="+")

        # 兼容旧状态变量（映射到顶栏胶囊与底栏）
        self.env_var = tk.StringVar(value="待检测")
        self.status_var = tk.StringVar(value="")
        self.bind_summary_var = tk.StringVar(value="当前锁定: -")
        self.light = tk.Label(self, text="●")   # 隐形兼容占位

        # ===== 2. 底部状态栏 + 可折叠日志抽屉（先 pack bottom，确保节点区自适应填满中间） =====
        self.footer_wrap = ctk.CTkFrame(self, fg_color=HEADER, corner_radius=0)
        self.footer_wrap.pack(side="bottom", fill="x")
        ctk.CTkFrame(self.footer_wrap, height=1, fg_color=SEP, corner_radius=0).pack(fill="x")

        # 单行动态底栏（点击原地展开/收起日志抽屉）
        fbar = ctk.CTkFrame(self.footer_wrap, fg_color="transparent", height=32)
        fbar.pack(fill="x", padx=PAD)
        fbar.pack_propagate(False)
        self.btn_log_toggle = ctk.CTkButton(
            fbar, text="展开日志 ▲", width=78, height=22, corner_radius=6,
            font=("Microsoft YaHei UI", 11), fg_color="transparent", hover_color=CARD2,
            text_color=LABEL_2, command=self._toggle_log)
        self.btn_log_toggle.pack(side="right", padx=(8, 0))
        self.status_lbl = ctk.CTkLabel(fbar, textvariable=self.status_var,
                                       font=("Microsoft YaHei UI", 11), text_color=LABEL_2)
        self.status_lbl.pack(side="right", padx=(10, 0))
        self.last_log_lbl = ctk.CTkLabel(
            fbar, text="就绪 — 单击「展开日志」查看完整运行记录", anchor="w",
            font=("Cascadia Code", 11), text_color=LABEL_2)
        self.last_log_lbl.pack(side="left", fill="x", expand=True)
        for fw in (fbar, self.last_log_lbl):
            fw.bind("<Button-1>", lambda e: self._toggle_log(), add="+")

        # 折叠日志抽屉（默认隐藏，点击展开时 pack 到 footer_wrap 内）
        self.log_drawer = ctk.CTkFrame(self.footer_wrap, fg_color=BG, height=150, corner_radius=0)
        self.log_drawer.pack_propagate(False)
        ctk.CTkFrame(self.log_drawer, height=1, fg_color=SEP, corner_radius=0).pack(fill="x")
        self.logbox = ctk.CTkTextbox(self.log_drawer, font=FONT_MS, fg_color="transparent",
                                     text_color=LABEL_2, wrap="none", height=144)
        self.logbox.pack(fill="both", expand=True, padx=12, pady=4)
        self.logbox.configure(state="disabled")

        # 按需进度条（平时隐藏不占位，仅扫描/优选期间出现）
        self.progrow = ctk.CTkFrame(self, fg_color="transparent")
        self.prog_var = ctk.StringVar(value="")
        ctk.CTkLabel(self.progrow, textvariable=self.prog_var, font=("Microsoft YaHei UI", 11),
                     text_color=LABEL_2, anchor="e").pack(fill="x")
        self.progress = ctk.CTkProgressBar(self.progrow, progress_color=BLUE, fg_color=CARD2,
                                           corner_radius=3, height=5)
        self.progress.set(0)
        self.progress.pack(fill="x", pady=(2, 0))

        # ===== 3. 主内容区：样式 1 极简节点卡片（可用置顶 + 失效默认折叠） =====
        main = ctk.CTkFrame(self, fg_color="transparent")
        main.pack(fill="both", expand=True, padx=PAD, pady=(12, 8))

        # 极简控制行：可用节点计数 + 美区/全部切换 + 操作提示
        ctrl_bar = ctk.CTkFrame(main, fg_color="transparent")
        ctrl_bar.pack(fill="x", pady=(0, 8))
        self.avail_title_lbl = ctk.CTkLabel(
            ctrl_bar, text="可用节点", font=("Microsoft YaHei UI", 13, "bold"), text_color=LABEL)
        self.avail_title_lbl.pack(side="left")

        seg_wrap = ctk.CTkFrame(ctrl_bar, fg_color=CARD, corner_radius=8,
                                border_width=1, border_color=SEP)
        seg_wrap.pack(side="left", padx=(12, 0))
        self.btn_scope_us = ctk.CTkButton(
            seg_wrap, text="美区", width=50, height=24, corner_radius=6,
            font=("Microsoft YaHei UI", 11), command=lambda: self._set_node_scope("us"))
        self.btn_scope_us.pack(side="left", padx=(2, 1), pady=2)
        self.btn_scope_all = ctk.CTkButton(
            seg_wrap, text="全部", width=50, height=24, corner_radius=6,
            font=("Microsoft YaHei UI", 11), command=lambda: self._set_node_scope("all"))
        self.btn_scope_all.pack(side="left", padx=(1, 2), pady=2)

        ctk.CTkLabel(ctrl_bar, text="专用通道 18026 · 悬停点「切换」或双击设出口 · 右键更多",
                     font=("Microsoft YaHei UI", 11), text_color=LABEL_2).pack(side="right")

        # 样式 1 两段式卡片容器
        self.node_deck = nv.NodeDeck(main, on_select=self.on_select,
                                     on_activate=lambda n: self._switch_to(n, target="ag"),
                                     on_menu=self.on_right_click, height=340)
        self.node_deck.pack(fill="both", expand=True)

        self._row_menu = tk.Menu(self, tearoff=0, bg="#1E1E24", fg=LABEL,
                                 activebackground=BLUE, activeforeground=LABEL,
                                 relief="flat", bd=1, font=("Microsoft YaHei UI", 11))
        self._row_menu.add_command(label="  设为 Antigravity 出口 (18026)",
                                   command=lambda: self.on_assign_selected("ag"))
        self._row_menu.add_separator()
        self._row_menu.add_command(label="  标记 Agent 已验证", command=self.on_mark_verified)

        self._sync_target_controls()
        self._update_bind_summary()
        self._sync_launch_buttons()

    def _open_tools_menu(self):
        try:
            x = self.btn_tools.winfo_rootx()
            y = self.btn_tools.winfo_rooty() + self.btn_tools.winfo_height() + 4
            self._tools_menu.tk_popup(x, y)
        finally:
            try:
                self._tools_menu.grab_release()
            except Exception:
                pass

    # ---------- 顶栏账号选择器（复用 agy-minibar 凭据库，零冲突预选） ----------
    @staticmethod
    def _fmt_quota_tag(item):
        h5 = item.get("h5")
        wk = item.get("wk")
        parts = []
        if isinstance(h5, (int, float)):
            parts.append("5H %d%%" % int(round(h5)))
        if isinstance(wk, (int, float)):
            parts.append("周 %d%%" % int(round(wk)))
        return ("  [%s]" % " · ".join(parts)) if parts else ""

    def _update_acct_button(self):
        sel = str(getattr(self, "_acct_selected", "") or "").strip()
        active = str(getattr(self, "_acct_active", "") or "").strip()
        picked = bool(getattr(self, "_acct_user_picked", False))
        if sel == account_switcher.NEW_LOGIN_SENTINEL:
            txt = "＋ 新账号登录 ▾"
            fg, bd, tc = nv.blend(YELLOW, CARD2, 0.14), YELLOW, YELLOW
        elif sel:
            short = account_switcher.short_email(sel)
            if len(short) > 10:
                short = short[:9] + "…"
            is_switch = bool(picked and (not active or sel.lower() != active.lower()))
            if is_switch:
                txt = "● %s ▾" % short
                fg, bd, tc = nv.blend(BLUE, CARD2, 0.18), BLUE, LABEL
            else:
                txt = "👤 %s ▾" % short
                fg, bd, tc = CARD2, "#32323A", "#D1D1D6"
        else:
            txt = "👤 未登录 ▾"
            fg, bd, tc = CARD2, "#32323A", LABEL_2
        try:
            self.btn_acct.configure(text=txt, fg_color=fg, border_color=bd, text_color=tc)
        except Exception:
            pass

    def _apply_acct_snap(self, snap):
        active, items, mt, ts = snap
        prev_active = self._acct_active
        self._acct_active = active or ""
        self._acct_items = list(items or [])
        self._acct_mtime = mt
        self._acct_last_sync = ts
        if not self._acct_user_picked:
            self._acct_selected = self._acct_active
        elif (self._acct_selected != account_switcher.NEW_LOGIN_SENTINEL
              and self._acct_active
              and self._acct_active.lower() == self._acct_selected.lower()):
            # 外部（如 agy-minibar）已切换到目标账号，自动同步复位预选态
            self._acct_user_picked = False
        if prev_active and self._acct_active and prev_active.lower() != self._acct_active.lower():
            self.log("[账号] 检测到本机活跃账号已更新: %s -> %s" % (prev_active, self._acct_active))
        self._update_acct_button()
        self._refresh_tray_tooltip()

    def _refresh_accounts_async(self, log_result=False):
        def _work():
            try:
                mt = account_switcher.get_account_state_mtime()
                active, items = account_switcher.list_accounts()
                snap = (active, items, mt, time.time())
                def _ui():
                    self._apply_acct_snap(snap)
                    if log_result:
                        self.log("[账号] 已刷新账号列表：共 %d 个，当前活跃=%s" % (
                            len(items), active or "未登录"))
                self.after(0, _ui)
            except Exception as e:
                if log_result:
                    self.after(0, lambda err=e: self._log_colored("[账号] 刷新失败: %s" % str(err)[:60], RED))
        threading.Thread(target=_work, daemon=True).start()

    def _select_account(self, target):
        """仅更新 UI 预选目标，绝不在选号瞬间写入 Windows 凭据。"""
        if target == account_switcher.NEW_LOGIN_SENTINEL:
            self._acct_selected = account_switcher.NEW_LOGIN_SENTINEL
            self._acct_user_picked = True
            self._update_acct_button()
            self._refresh_tray_tooltip()
            self._log_colored("[账号] 已预选「新增/重新授权账号」（点击「启动 App」时先备份原号再清空凭据）", YELLOW)
            return
        em = str(target or "").strip()
        if not account_switcher.is_valid_email(em):
            return
        self._acct_selected = em
        if self._acct_active and em.lower() == self._acct_active.lower():
            self._acct_user_picked = False
            self.log("[账号] 已恢复默认账号: %s（启动 App 时不改动凭据）" % em)
        else:
            self._acct_user_picked = True
            self._log_colored("[账号] 已预选启动账号: %s（点击「启动 App」时安全切换凭据）" % em, BLUE)
        self._update_acct_button()
        self._refresh_tray_tooltip()

    def _open_acct_menu(self):
        try:
            # 毫秒级实时校准本机真实活跃凭据，消除 3s 看门狗窗口期状态滞后
            try:
                mt_now = account_switcher.get_account_state_mtime()
                live_now = account_switcher.get_active_account()
                if (mt_now != self._acct_mtime
                        or live_now.lower() != str(self._acct_active or "").lower()
                        or not self._acct_items):
                    active_em, fresh_items = account_switcher.list_accounts()
                    self._apply_acct_snap((active_em, fresh_items, mt_now, time.time()))
            except Exception:
                pass
            self._acct_menu.delete(0, "end")
            items = list(getattr(self, "_acct_items", []) or [])
            sel = str(getattr(self, "_acct_selected", "") or "").strip()
            sel_low = sel.lower()
            if not items:
                self._acct_menu.add_command(label="  （暂未检测到本地已存账号）", state="disabled")
            else:
                for it in items:
                    em = it.get("email", "")
                    short = it.get("short") or account_switcher.short_email(em)
                    is_cur = bool(it.get("is_current"))
                    has_tok = bool(it.get("has_token"))
                    is_sel = bool(sel and sel != account_switcher.NEW_LOGIN_SENTINEL and em.lower() == sel_low)
                    mark = "✓ " if is_sel else ("● " if is_cur else "○ ")
                    qtxt = self._fmt_quota_tag(it)
                    suffix = "  (当前)" if is_cur else ("" if has_tok else "  (需先授权)")
                    lbl = "  %s%s%s%s" % (mark, short, qtxt, suffix)
                    if has_tok or is_cur:
                        self._acct_menu.add_command(
                            label=lbl,
                            command=lambda e=em: self._select_account(e),
                        )
                    else:
                        self._acct_menu.add_command(label=lbl, state="disabled")
            self._acct_menu.add_separator()
            new_mark = "✓ " if sel == account_switcher.NEW_LOGIN_SENTINEL else "＋ "
            self._acct_menu.add_command(
                label="  %s新增/重新授权账号（清空凭据启动）" % new_mark,
                command=lambda: self._select_account(account_switcher.NEW_LOGIN_SENTINEL),
            )
            self._acct_menu.add_separator()
            self._acct_menu.add_command(
                label="  ↺ 刷新账号列表",
                command=lambda: self._refresh_accounts_async(log_result=True),
            )
            x = self.btn_acct.winfo_rootx()
            y = self.btn_acct.winfo_rooty() + self.btn_acct.winfo_height() + 4
            self._acct_menu.tk_popup(x, y)
        finally:
            try:
                self._acct_menu.grab_release()
            except Exception:
                pass

    def _toggle_log(self):
        self._log_open = not self._log_open
        w = max(self.winfo_width(), 900)
        h = self.winfo_height()
        if self._log_open:
            self.log_drawer.pack(fill="x")
            self.btn_log_toggle.configure(text="收起日志 ▼")
            self.geometry("%dx%d" % (w, h + 150))
        else:
            self.log_drawer.pack_forget()
            self.btn_log_toggle.configure(text="展开日志 ▲")
            self.geometry("%dx%d" % (w, max(460, h - 150)))

    def _show_progress(self, show):
        if self._prog_hide_job:
            try:
                self.after_cancel(self._prog_hide_job)
            except Exception:
                pass
            self._prog_hide_job = None
        if show and not self._prog_visible:
            self.progrow.pack(side="bottom", fill="x", padx=16, pady=(0, 6), after=self.footer_wrap)
            self._prog_visible = True
        elif not show and self._prog_visible:
            self.progrow.pack_forget()
            self._prog_visible = False

    # ---------- 拖拽 ----------
    def _drag_start(self, e):
        self._drag_x = e.x_root - self.winfo_x()
        self._drag_y = e.y_root - self.winfo_y()

    def _drag_move(self, e):
        self.geometry("+%d+%d" % (e.x_root - self._drag_x, e.y_root - self._drag_y))

    # ---------- 托盘 ----------
    def _tray_image(self, state="idle"):
        img = self._tray_cache.get(state)
        if img is None:
            img = nv.make_tray_icon(state=state, size=64)
            self._tray_cache[state] = img
        return img

    def _setup_tray(self):
        try:
            import pystray
        except Exception as e:
            self.after(500, lambda e=e: self.log("托盘依赖缺失(%s)" % e))
            return
        menu = pystray.Menu(
            pystray.MenuItem("显示面板", self._tray_show, default=True),
            pystray.MenuItem("启动 App", lambda icon=None, item=None: self.after(0, lambda: self.launch_app(from_tray=True))),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("退出", self._tray_quit),
        )
        self._icon = pystray.Icon("antigravity_panel", self._tray_image("idle"),
                                  "Antigravity 代理面板", menu)
        threading.Thread(target=self._icon.run, daemon=True).start()

    def _sync_tray_icon(self, state, node_name, conn_cnt=0):
        self._last_tray_args = (state, node_name, conn_cnt)
        if not self._icon:
            return
        short = (nv.split_name(node_name)[1] if node_name else "-")[:26]
        tag = {"live": "使用中 (%d连接)" % conn_cnt, "idle": "已锁定·空闲",
               "down": "已锁定·断联", "none": "未锁定"}.get(state, "")
        act_short = account_switcher.short_email(self._acct_active)[:18] if self._acct_active else "未登录"
        sel = str(getattr(self, "_acct_selected", "") or "").strip()
        if self._acct_user_picked and sel == account_switcher.NEW_LOGIN_SENTINEL:
            acct_line = "账号: %s -> 新号登录" % act_short
        elif self._acct_user_picked and sel and sel.lower() != str(self._acct_active or "").lower():
            acct_line = "账号: %s -> 预选 %s" % (act_short, account_switcher.short_email(sel)[:16])
        else:
            acct_line = "账号: %s" % act_short
        title = ("Antigravity 代理面板\n%s · %s\n%s" % (tag, short, acct_line))[:124]
        sig = (state, title)
        if sig == self._tray_sig:
            return
        self._tray_sig = sig
        try:
            self._icon.icon = self._tray_image(state)
            self._icon.title = title
        except Exception:
            pass

    def _refresh_tray_tooltip(self):
        args = getattr(self, "_last_tray_args", None)
        if args:
            self._sync_tray_icon(*args)

    def _to_tray(self):
        if not getattr(self, "_tray_hint_logged", False):
            self._tray_hint_logged = True
            self.log("面板已最小化至系统托盘（持续守护 18026 与登录 PAC；彻底退出请右键托盘点「退出」）")
        self.withdraw()

    def _tray_show(self, icon=None, item=None):
        self.after(0, self._restore)

    def _restore(self):
        self.deiconify(); self.lift()

    def _tray_quit(self, icon=None, item=None):
        self.after(0, self._really_quit)

    def _really_quit(self):
        if not getattr(self, "_selftest", False):
            try:
                # 面板退出会关闭内置 PAC HTTP 服务，必须同步卸载系统 AutoConfigURL，避免死链阻塞网页
                login_guard.restore_system_pac()
                login_guard.restore_edge_pac()
                if not _has_proxied_ag_running():
                    login_guard.cleanup_pac()
            except Exception:
                pass
        try:
            if self._icon: self._icon.stop()
        except Exception: pass
        self.destroy()

    # ---------- 工具 ----------
    _MAX_LOG_LINES = 1200

    def _trim_logbox(self):
        """限制日志框最大行数，避免长时驻留托盘缓慢吃内存与拖慢渲染。"""
        try:
            inner = self.logbox._textbox
            total = int(inner.index("end-1c").split(".")[0])
            if total > self._MAX_LOG_LINES:
                drop = total - self._MAX_LOG_LINES + 200
                inner.delete("1.0", "%d.0" % (drop + 1))
        except Exception:
            pass

    def _update_footer_log(self, text, color=LABEL_2):
        one = str(text or "").replace("\r", " ").replace("\n", " ").strip()
        if len(one) > 78:
            one = one[:77] + "…"
        try:
            self.last_log_lbl.configure(text=one, text_color=color)
        except Exception:
            pass

    def log(self, msg):
        line = "[%s] %s" % (time.strftime("%H:%M:%S"), msg)
        self.logbox.configure(state="normal")
        self.logbox.insert("end", line + "\n")
        self._trim_logbox()
        self.logbox.see("end")
        self.logbox.configure(state="disabled")
        self._update_footer_log(line, LABEL_2)

    def _update_top_pill(self, state, node_name=None, override_txt=None):
        self._active_state = state
        short = nv.split_name(node_name)[1] if node_name else ""
        if override_txt:
            txt, tc, bg = "  ● %s  " % override_txt, RED if state == "down" else LABEL_2, nv.blend(RED if state == "down" else LABEL_2, HEADER, 0.16)
        elif state == "live":
            txt = "  ● 使用中 · %s  " % short
            tc, bg = GREEN, nv.blend(GREEN, HEADER, 0.16)
        elif state == "idle":
            txt = "  ○ 已锁定 · %s  " % short
            tc, bg = "#A1D4B4", nv.blend(GREEN, HEADER, 0.11)
        elif state == "down":
            txt = "  ● 断联 · %s  " % (short or "18026 未就绪")
            tc, bg = RED, nv.blend(RED, HEADER, 0.16)
        else:
            txt, tc, bg = "  ○ 未锁定出口  ", LABEL_2, CARD2
        try:
            self.top_pill.configure(text=txt, text_color=tc, fg_color=bg)
        except Exception:
            pass

    def set_env(self, ok, detail):
        if ok == "direct":
            self.light.configure(fg=YELLOW); self.env_ok = True
            self.env_var.set("直连模式 — %s" % detail)
        elif ok is None:
            self.light.configure(fg=LABEL_2); self.env_ok = False
            self.env_var.set("状态：%s" % detail)
            self._update_top_pill("down", override_txt=detail)
        elif ok:
            self.light.configure(fg=GREEN); self.env_ok = True
            self.env_var.set("环境可用 — %s" % detail)
        else:
            self.light.configure(fg=RED); self.env_ok = False
            self.env_var.set("不可用 — %s" % detail)
            self._update_top_pill("down", self.ag_node or self.state_data.get("default_node"))
        self.set_launch_enabled(self.env_ok)

    def _sync_target_controls(self):
        for btn, active in (
            (self.btn_scope_us, self.node_scope == "us"),
            (self.btn_scope_all, self.node_scope == "all"),
        ):
            btn.configure(fg_color=BLUE if active else "transparent",
                          hover_color=BLUE if active else HOVER,
                          text_color=LABEL if active else LABEL_2)

    def _update_bind_summary(self):
        ag = self.ag_node or self.state_data.get("default_node") or "-"
        short_ag = ag if len(ag) <= 28 else (ag[:27] + "…")
        self.bind_summary_var.set("当前锁定(18026): %s" % short_ag)

    def _set_node_scope(self, scope):
        if scope not in ("us", "all"):
            return
        self.node_scope = scope
        self._sync_target_controls()
        self._apply_scope_filter()
        self.refresh_tree()

    def _filter_nodes(self, all_members, scope):
        if scope == "us":
            return sorted([m for m in all_members if re.search(r"美|🇺🇸", m)], key=order_key)
        return sorted(all_members, key=lambda m: (0 if re.search(r"美|🇺🇸", m) else 1, order_key(m), m))

    def _apply_scope_filter(self):
        if self._all_group_nodes:
            self.nodes = self._filter_nodes(self._all_group_nodes, self.node_scope)

    def get_group(self):
        self.group = find_main_group(api("GET", "/proxies"))
        return self.group

    def scope_nodes(self, scope=None, all_proxies=None):
        if not self.group:
            self.get_group()
        snap = api("GET", "/proxies/" + self.group)
        all_p = all_proxies if all_proxies is not None else (api("GET", "/proxies").get("proxies", {}) or {})
        real = [m for m in snap.get("all", [])
                if m not in ("DIRECT", "REJECT")
                and (all_p.get(m) or {}).get("type") not in GROUP_TYPES]
        self._all_group_nodes = real
        return self._filter_nodes(real, scope or self.node_scope)

    def us_nodes(self):
        return self.scope_nodes(scope="us")

    def verdict_of(self, node):
        with _STATE_LOCK:
            return dict(self.state_data.get("last_scan", {}).get(node, {}))

    def _pulse_tick(self):
        """使用中状态点的轻量呼吸动画（700ms 一拍）。"""
        self._pulse_phase = not self._pulse_phase
        try:
            self.node_deck.pulse(self._pulse_phase)
            if self._active_state == "live":
                self.top_pill.configure(
                    text_color=GREEN if self._pulse_phase else nv.blend(GREEN, HEADER, 0.6))
        except Exception:
            pass
        self.after(700, self._pulse_tick)

    @staticmethod
    def _fmt_ago(ts):
        if not ts:
            return "本次未见"
        sec = max(0, int(time.time() - ts))
        if sec < 60:
            return "%d 秒前" % max(1, sec)
        if sec < 3600:
            return "%d 分钟前" % (sec // 60)
        return "%d 小时前" % (sec // 3600)

    def _probe_delays(self, nodes):
        """后台逐个触发 mihomo delay 测试，补齐无 history 节点的延迟。"""
        import time as _t
        from launch_antigravity import pipe_http, find_pipe
        if not find_pipe():
            self._delay_probing = False
            return
        for name in nodes:
            try:
                import urllib.parse
                enc = urllib.parse.quote(name, safe="")
                st, payload = pipe_http("GET",
                    f"/proxies/{enc}/delay?timeout=6000&url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204")
                import json as _json
                d = _json.loads(payload).get("delay") if payload else None
                if st == 200 and d:
                    self.dead_nodes.discard(name)
                    self.after(0, lambda n=name, v=d: self._log_colored(
                        "[延迟] %s -> %dms" % (n, v), LABEL_2))
                else:
                    self.dead_nodes.add(name)
            except Exception:
                self.dead_nodes.add(name)
            _t.sleep(1)
        self._delay_probing = False
        self.after(0, self.refresh_status)

    def _build_node_items(self):
        """收集并排序全部当前作用域节点的视图字典列表。"""
        items = []
        dead_set = getattr(self, "dead_nodes", set())
        delays = getattr(self, "node_delays", {})
        for node in self.nodes:
            v = self.verdict_of(node)
            ev = ip_purity.evaluate_ip(v.get("ip") or "", {
                "org": v.get("org"), "isp": v.get("isp"), "as": v.get("as_"),
                "hosting": v.get("flag_hosting"), "proxy": v.get("flag_proxy"),
                "mobile": v.get("flag_mobile"),
            })
            agent_txt = {0: "✗ 被拒", 10: "✗ 同段被拒", 60: "◐ 同段可用",
                         90: "✓ 已验证", 95: "✓ 已验证", 30: "⚠ 同段风险"}.get(
                ev["agent_score"], "⚠ 未验证")

            if ev["tier"] == "blocked":
                level, verdict = "fail", "不可用"
            elif v.get("tested") and not v.get("clean"):
                if v.get("ip") and v.get("country") not in (None, "US"):
                    level, verdict = "maybe", "%s可达" % v.get("country")
                elif ev["tier"] in ("trusted", "probable"):
                    level, verdict = "fail", "曾可用/现败"
                else:
                    level, verdict = "fail", "失败"
            elif ev["tier"] == "trusted":
                level, verdict = "ok", "可用"
            elif ev["tier"] == "probable":
                level, verdict = "maybe", "同段可用"
            elif v.get("tested") and v.get("clean"):
                level, verdict = "ok", "可用"
            else:
                level, verdict = "none", "未测"

            items.append({
                "name": node,
                "level": level,
                "tier": ev["tier"],
                "delay": delays.get(node),
                "dead": node in dead_set,
                "ip": v.get("ip") or "-",
                "org": v.get("org") or "-",
                "net": ev["network_score"] if v.get("ip") else None,
                "verdict": verdict,
                "agent_txt": agent_txt,
                "gemini": v.get("gemini_http") or "-",
            })
        items.sort(key=lambda it: (
            ip_purity.TIER_ORDER.get(it["tier"], 3),
            -(it["net"] if it["net"] is not None else 0),
        ))
        return items

    def refresh_tree(self):
        ag_bound = self.ag_node or self.state_data.get("default_node")
        items = self._build_node_items()
        usage = getattr(self, "ag_usage", {}) or {}
        dead_set = getattr(self, "dead_nodes", set())

        if not ag_bound:
            active_state = "none"
        elif ag_bound in dead_set or getattr(self, "_ag_exit_down", False):
            active_state = "down"
        elif usage.get("count", 0) > 0:
            active_state = "live"
        else:
            active_state = "idle"

        if self._sel_node and not any(it["name"] == self._sel_node for it in items):
            self._sel_node = None

        verge_chip = self.current_node if (self.current_node and self.current_node != ag_bound) else None

        last_ago = self._fmt_ago(getattr(self, "_ag_last_active", 0.0))
        live_conn_node = usage.get("node")
        mismatch = live_conn_node if (active_state == "live" and live_conn_node and live_conn_node != ag_bound) else None

        sig = repr((items, ag_bound, active_state, verge_chip,
                    usage.get("count", 0), round(usage.get("up", 0), 0), round(usage.get("down", 0), 0),
                    last_ago, mismatch))
        if sig == getattr(self, "_tree_sig", None):
            return
        self._tree_sig = sig

        ok_cnt, _fail_cnt = self.node_deck.set_data(
            items, locked=ag_bound, active_state=active_state, usage=usage,
            last_ago=last_ago, mismatch=mismatch, verge=verge_chip)
        self.avail_title_lbl.configure(text="可用节点  %d" % ok_cnt)
        self._update_top_pill(active_state, ag_bound)
        self._sync_tray_icon(active_state, ag_bound, usage.get("count", 0))

    def refresh_status(self):
        """v8: UI 线程零阻塞 —— 单链 3s 轻量看门狗，全部 IO（mihomo API / 漂移修复）在后台线程做。"""
        tid = getattr(self, "_refresh_timer", None)
        if tid:
            try:
                self.after_cancel(tid)
            except Exception:
                pass
            self._refresh_timer = None
        if getattr(self, "_status_inflight", False):
            self._refresh_timer = self.after(3000, self.refresh_status)
            return
        self._status_inflight = True
        is_busy = bool(self.scanning)
        managed_active = bool(getattr(self, "_managed_ag_launched", False))
        def work():
            data = {}
            # 轻量感知本地账号库/指针变更（0 写盘，mtime 变更或每 30s 刷新一次，独立于 Clash 状态）
            try:
                now_acct = time.time()
                mt = account_switcher.get_account_state_mtime()
                if (self._acct_mtime is None
                        or mt != self._acct_mtime
                        or (now_acct - getattr(self, "_acct_last_sync", 0.0) >= 30.0)):
                    active_em, acct_items = account_switcher.list_accounts()
                    data["acct_snap"] = (active_em, acct_items, mt, now_acct)
            except Exception:
                pass
            try:
                if not self.group:
                    self.get_group()
                if not self.group:
                    data["error"] = "未找到含美区节点的主选择组"
                    self.after(0, lambda d=data: self._apply_status(d))
                    return
                try:
                    snap = api("GET", "/proxies/" + self.group)
                except Exception:
                    # 2026-12-06 修复: Clash Verge 切换订阅后旧主组名会 404，自动失效缓存并重新发现新主组
                    invalidate_main_group_cache()
                    self.group = None
                    self.get_group()
                    if not self.group:
                        raise
                    snap = api("GET", "/proxies/" + self.group)
                # 3 秒轻量看门狗 A：非扫描期间，实时检测 Verge 重载/节点漂移并立即恢复 18026
                now = time.time()
                if not is_busy:
                    reason = runtime_drift_reason()
                    if reason and (now - getattr(self, "_last_auto_reconcile", 0.0) >= 8.0):
                        ok_rec, note_rec = reconcile_runtime_listeners()
                        if not ok_rec:
                            self._last_auto_reconcile = now
                        data["auto_reconcile"] = (reason, ok_rec, note_rec)
                        if ok_rec:
                            try:
                                snap = api("GET", "/proxies/" + self.group)
                            except Exception:
                                invalidate_main_group_cache()
                                self.group = None
                                self.get_group()
                                snap = api("GET", "/proxies/" + self.group)
                data["current_node"] = snap.get("now")
                allp = api("GET", "/proxies").get("proxies", {})
                node_delays, no_data, dead_nodes = {}, [], set()
                for m in snap.get("all", []):
                    info = allp.get(m, {}) or {}
                    h = info.get("history") or []
                    if info.get("alive") is False or (h and h[-1].get("delay", 0) == 0):
                        dead_nodes.add(m)
                    if h and h[-1].get("delay", 0) > 0:
                        node_delays[m] = h[-1]["delay"]
                    else:
                        no_data.append(m)
                data["node_delays"] = node_delays
                data["no_data"] = no_data
                data["dead_nodes"] = dead_nodes
                data["ag_usage"] = self._sample_ag_usage(now)
                data["all_nodes"] = [
                    m for m in snap.get("all", [])
                    if m not in ("DIRECT", "REJECT")
                    and (allp.get(m) or {}).get("type") not in GROUP_TYPES
                ]
                proxied_running = _has_proxied_ag_running()
                data["proxied_running"] = proxied_running
                # 看门狗 B：确保日常 Edge 不被旧版 PAC 残留锁死；托管 App 运行期间热守护系统谷歌 PAC，退出后自动还原
                try:
                    ep_ok, _ = login_guard.edge_pac_state()
                    if not ep_ok:
                        ok_r, msg_r = login_guard.restore_edge_pac()
                        if ok_r and "已还原" in msg_r:
                            data["edge_pac_healed"] = [msg_r]
                except Exception:
                    pass
                try:
                    ec_ok, ec_msg, _ = login_guard.edge_conflict_state()
                    data["edge_conflict"] = "" if ec_ok else ec_msg
                except Exception:
                    data["edge_conflict"] = ""
                if proxied_running and (not getattr(self, "_selftest", False)):
                    try:
                        inet = login_guard._read_inet_settings()
                        sig = (inet["proxy_enable"], inet["proxy_server"])
                        sig_changed = (self._last_inet_proxy_sig is not None and sig != self._last_inet_proxy_sig)
                        sp_ok, _ = login_guard.system_pac_state(require_active=True)
                        if (not sp_ok) or sig_changed:
                            sys_fixes = login_guard.heal_system_pac(force_refresh=sig_changed)
                            if sys_fixes:
                                data["sys_pac_healed"] = sys_fixes
                        self._last_inet_proxy_sig = sig
                    except Exception:
                        pass
                if (not proxied_running) and managed_active:
                    try:
                        td = login_guard.teardown_runtime_guards()
                        self._last_inet_proxy_sig = None
                        data["guards_torndown"] = td
                    except Exception:
                        pass
                # 看门狗 C：巡检未走面板代理的裸连 Antigravity
                try:
                    data["unproxied"] = tuple(find_unproxied_antigravity_pids())
                except Exception:
                    data["unproxied"] = ()
                b_ag = read_binding(NF_ACC6_PORT)
                data["ag_bound"] = b_ag.get("node") if b_ag else None
                data["iso"] = isolation_text()
            except Exception as e:
                data["error"] = str(e)[:60]
            self.after(0, lambda d=data: self._apply_status(d))
        threading.Thread(target=work, daemon=True).start()
        self._refresh_timer = self.after(3000, self.refresh_status)

    def _sample_ag_usage(self, now):
        """查询 mihomo /connections 上经 18026 (NF_ACC6_PORT) 的实时活跃连接与速率。"""
        usage = {"count": 0, "node": None, "up": 0.0, "down": 0.0}
        try:
            cd = api("GET", "/connections") or {}
            target_port = str(int(NF_ACC6_PORT))
            cur_map, hits = {}, {}
            for conn in (cd.get("connections") or []):
                if not isinstance(conn, dict):
                    continue
                meta = conn.get("metadata") or {}
                if str(meta.get("inboundPort") or "") != target_port:
                    continue
                cid = conn.get("id")
                up_b = int(conn.get("upload") or 0)
                dn_b = int(conn.get("download") or 0)
                if cid:
                    cur_map[cid] = (up_b, dn_b)
                chains = conn.get("chains") or []
                if chains:
                    hits[chains[0]] = hits.get(chains[0], 0) + 1
            usage["count"] = len(cur_map)
            if hits:
                usage["node"] = max(hits, key=hits.get)
            prev_map = getattr(self, "_conn_prev", None)
            prev_ts = getattr(self, "_conn_prev_ts", 0.0)
            if prev_map is not None and prev_ts > 0:
                dt = max(now - prev_ts, 0.5)
                d_up = sum((u - prev_map[k][0]) if k in prev_map else u for k, (u, _) in cur_map.items()
                           if (k not in prev_map or u >= prev_map[k][0]))
                d_dn = sum((d - prev_map[k][1]) if k in prev_map else d for k, (_, d) in cur_map.items()
                           if (k not in prev_map or d >= prev_map[k][1]))
                usage["up"] = d_up / dt
                usage["down"] = d_dn / dt
            self._conn_prev = cur_map
            self._conn_prev_ts = now
        except Exception:
            pass
        return usage

    def _apply_status(self, data):
        """v8: 后台数据落地 UI（纯内存/绘制操作）。"""
        self._status_inflight = False
        try:
            if data.get("acct_snap"):
                self._apply_acct_snap(data["acct_snap"])
            if "error" in data:
                self.set_env(None, "Clash 未运行")
                self.status_var.set("提示: %s（点「体检修复」可自动拉起 Clash Verge）" % data["error"])
                if not getattr(self, "_guide_fired", False):
                    self._guide_fired = True
                    self.after(400, self._first_run_guide)
            else:
                self.current_node = data["current_node"]
                self.node_delays = data["node_delays"]
                m_dead = data.get("dead_nodes") or set()
                for n_ok in self.node_delays:
                    if n_ok not in m_dead:
                        self.dead_nodes.discard(n_ok)
                self.dead_nodes.update(m_dead)
                self.ag_usage = data.get("ag_usage") or {}
                if self.ag_usage.get("count", 0) > 0:
                    self._ag_last_active = time.time()
                if data.get("ag_bound"):
                    self.ag_node = data["ag_bound"]
                self._update_bind_summary()
                if data.get("sys_pac_healed"):
                    for msg_sp in data["sys_pac_healed"]:
                        self._log_colored("[登录PAC] %s" % msg_sp, GREEN)
                if data.get("guards_torndown"):
                    self._managed_ag_launched = False
                    td = data["guards_torndown"]
                    if td.get("removed_pac") or td.get("edge_restored") or td.get("sys_pac_restored"):
                        self._log_colored(
                            "[清理] 面板 App 已退出，已自动卸载系统谷歌 PAC、清理临时 webview PAC 并还原默认设置",
                            LABEL_2)
                elif data.get("proxied_running"):
                    self._managed_ag_launched = True
                # 无延迟数据的节点主动触发一次 delay 测试（限频: 每 60 秒最多一轮）
                no_data = data["no_data"]
                if no_data and not getattr(self, "_delay_probing", False):
                    if time.time() - getattr(self, "_last_delay_probe", 0) > 60:
                        self._delay_probing = True
                        self._last_delay_probe = time.time()
                        threading.Thread(target=self._probe_delays, daemon=True,
                                         args=(no_data,)).start()
                if data.get("auto_reconcile"):
                    reason, ok_rec, note_rec = data["auto_reconcile"]
                    if ok_rec:
                        self._log_colored(
                            "[看门狗] 检测到 %s，已秒级恢复 18026 绑定（保留当前 TUN）｜ %s"
                            % (reason, note_rec), GREEN)
                    else:
                        self._log_colored(
                            "[看门狗] 检测到 %s，自动恢复失败：%s" % (reason, note_rec), RED)
                if data.get("edge_pac_healed"):
                    now_log = time.time()
                    if now_log - getattr(self, "_last_edge_pac_log", 0.0) >= 60.0:
                        self._last_edge_pac_log = now_log
                        self._log_colored(
                            "[看门狗] %s" % "；".join(data["edge_pac_healed"]), GREEN)
                edge_conf = data.get("edge_conflict") or ""
                if edge_conf and edge_conf != getattr(self, "_last_edge_conflict_msg", ""):
                    self._last_edge_conflict_msg = edge_conf
                    if data.get("proxied_running"):
                        self._log_colored("[警告] %s" % edge_conf, YELLOW)
                elif not edge_conf:
                    self._last_edge_conflict_msg = ""
                unproxied = data.get("unproxied") or ()
                prev_unproxied = getattr(self, "_last_unproxied_pids", ())
                self._last_unproxied_pids = unproxied
                if unproxied and unproxied != prev_unproxied:
                    pids_s = ", ".join(str(pid) for pid, _ in unproxied)
                    self._log_colored(
                        "[提示] 检测到单独运行中的 Antigravity 进程 (PID=%s，未走面板代理)；如需切回面板隔离，请关闭它后在面板点「启动 App」。"
                        % pids_s, YELLOW)
                iso = data["iso"]
                new_status = "隔离正常 ✓" if "隔离正常" in iso else iso
                if unproxied:
                    pids_s = ",".join(str(pid) for pid, _ in unproxied)
                    new_status = "%s ｜ 单独运行中(PID=%s)" % (new_status, pids_s)
                if self.status_var.get() != new_status:      # v8: 变更守卫
                    self.status_var.set(new_status)
                if data.get("all_nodes"):
                    self._all_group_nodes = data["all_nodes"]
                    filtered = self._filter_nodes(self._all_group_nodes, self.node_scope)
                    if filtered != self.nodes:
                        self.nodes = filtered
                self.refresh_tree()
                if not self.env_ok and time.time() - getattr(self, "_last_env_recover", 0.0) >= 30.0:
                    self._last_env_recover = time.time()
                    self.after(200, lambda: self.on_env_check(check_google=False))
        except Exception as e:
            self.set_env(None, "内部错误 %s" % str(e)[:30])

    # ---------- 记忆上次节点 ----------
    def restore_last_node(self):
        """启动时恢复上次选定的 Antigravity 节点（绝不自动替用户改选节点或切回旧线）。"""
        b_ag = read_binding(NF_ACC6_PORT)
        last = self.state_data.get("default_node") or (b_ag.get("node") if b_ag else None)
        try:
            if not self.group:
                self.get_group()
            snap = api("GET", "/proxies/" + self.group)
            members = snap.get("all", [])

            if not last:
                self.after(0, lambda: self.log("无上次节点记录，请双击列表节点绑定 Antigravity (18026)"))
                return
            if last not in members:
                self.after(0, lambda l=last: self._log_colored(
                    "上次节点 %s 已不在当前订阅内（严禁自动换线，请手工双击重选）" % l, RED))
                return
            if self.state_data.get("default_node") != last:
                with _STATE_LOCK:
                    self.state_data["default_node"] = last
                    save_state(self.state_data, disk_node_wins=False)
                self.ag_node = last

            def _rebind():
                try:
                    eg = resolve_egress(group=self.group, prefer_port=NF_ACC6_PORT, strict_port=True)
                    if not eg.get("ok") or eg.get("proxy") != last:
                        ok_b, note_b = bind_listener_to_node(last, port=NF_ACC6_PORT)
                        self.after(0, lambda o=ok_b, n=note_b: self.log(
                            "重放 Antigravity(18026) 绑定 -> %s ｜ %s" % ("OK" if o else "失败", n)))
                    else:
                        self.after(0, lambda l=last: self.log("18026 当前已锁定节点 %s" % l))
                    self.after(150, lambda: self.on_env_check(check_google=False))
                except Exception as e:
                    self.after(0, lambda e=e: self.log("重放绑定异常: %s" % e))
            threading.Thread(target=_rebind, daemon=True).start()
        except Exception as e:
            self.after(0, lambda e=e: self.log("恢复上次节点失败: %s" % e))

    def set_launch_enabled(self, on):
        self.btn_app.configure(state="normal" if on else "disabled")

    # ---------- 控制动作 ----------
    def _prog_start(self, maximum):
        self._show_progress(True)
        self.progress.set(0)
        self._prog_max = maximum

    def _prog_step(self, done, total, elapsed, eta):
        self._show_progress(True)
        self.progress.set(done / max(total, 1))
        self.prog_var.set("%d/%d ｜ 剩余 ~%.0fs" % (done, total, eta))

    def _prog_done(self, msg):
        self.progress.set(1.0)
        self.prog_var.set(msg)
        if self._prog_visible:
            if self._prog_hide_job:
                try:
                    self.after_cancel(self._prog_hide_job)
                except Exception:
                    pass
            self._prog_hide_job = self.after(3500, lambda: self._show_progress(False))

    # ---------- 动作 ----------
    def on_env_check(self, check_google=True):
        group_snap = self.group
        def work():
            self.after(0, lambda: self.log("环境检测%s..." % ("（含 Gemini）" if check_google else "（静默）")))
            eg = resolve_egress(group=group_snap, prefer_port=NF_ACC6_PORT, strict_port=True)
            if not eg.get("ok") or not eg.get("url"):
                self._ag_exit_down = True
                self.after(0, self.refresh_tree)
                self.after(0, lambda: self.set_env(False, "18026 未就绪"))
                self.after(0, lambda r=eg.get("reason"): self._log_colored("环境检测 FAIL：%s" % r, RED))
                self.after(0, lambda: self._prog_done("18026未就绪"))
                return
            try:
                r = test_current_exit(eg["url"], check_google=check_google)
            except Exception as e:
                r = {}
                self.after(0, lambda e=e: self.log("检测异常: %r" % e))
            has_ip = bool(r.get("ip"))
            self._ag_exit_down = not has_ip
            if eg.get("proxy"):
                if has_ip:
                    self.dead_nodes.discard(eg["proxy"])
                else:
                    self.dead_nodes.add(eg["proxy"])
            cc = r.get("country") or "-"
            if check_google:
                ok_g = (r.get("google_204") in ("204", "200") or r.get("gemini_http") in ("200", "302"))
                ok_env = bool(has_ip and ok_g and r.get("region_blocked") is False)
                verdict = "已就绪" if ok_env else ("断联/不可达" if not has_ip else "Google受限")
            else:
                ok_env = has_ip
                verdict = ("已就绪" if cc == "US" else "已连通(%s)" % cc) if ok_env else "断联/不可用"
            self.after(0, self.refresh_tree)
            self.after(0, lambda o=ok_env, v=verdict: self.set_env(o, v))
            self.after(0, lambda: self.log("环境: 节点=%s ip=%s %s 纯净%s -> %s" % (
                eg.get("proxy") or "-", r.get("ip", "-"), cc, r.get("purity", "-"),
                "PASS" if ok_env else "FAIL")))
            self.after(0, lambda: self._prog_done("完成"))
        threading.Thread(target=work, daemon=True).start()

    def on_scan(self):
        """扫描全部美区节点（2026-11-21 重构，修复 P0-1）。

        探测流量经 panel-scan 专用通道（18027 listener，逐节点 API 切换）
        真实经过被测节点；全程不动主组、mixed-port 与生产 listener(18026)，
        目标程序出口零抖动。扫描只产出建议，不改任何选择（C3）。"""
        if self.scanning:
            return
        self.scanning = True
        for b in (self.btn_scan, self.btn_env):
            b.configure(state="disabled")
        scope_snap = self.node_scope
        def work():
            try:
                self.after(0, lambda: self.log("扫描开始（逐节点经 panel-scan 通道实测，约 4 秒/个）..."))
                if not self.group:
                    self.get_group()
                nodes = self.scope_nodes(scope=scope_snap)
                self.nodes = nodes
                ok_scan, note = ensure_scan_runtime(nodes)
                if not ok_scan:
                    self.after(0, lambda n=note: self._log_colored(
                        "扫描通道未就绪：%s（扫描已取消，未触碰主组与目标出口）" % n, RED))
                    return
                self.after(0, lambda n=note: self.log("扫描通道: %s" % n))
                results = {}
                best, best_score = None, -1
                total = len(nodes)
                self.after(0, lambda: self._prog_start(total))
                t0, done = time.time(), 0
                scan_url = "http://127.0.0.1:%d" % SCAN_PORT
                for node in nodes:
                    try:
                        api("PUT", "/proxies/" + SCAN_GROUP, {"name": node})
                    except Exception:
                        results[node] = {"tested": True, "clean": False}
                        done += 1
                        continue
                    time.sleep(0.4)
                    r = test_current_exit(scan_url)
                    r["tested"] = True
                    results[node] = r
                    if not r.get("ip") and r.get("google_204") == "000":
                        self.dead_nodes.add(node)
                    else:
                        self.dead_nodes.discard(node)
                    with _STATE_LOCK:
                        self.state_data.setdefault("last_scan", {})[node] = r
                        verified_set = set(self.state_data.get("verified", []))
                    done += 1
                    el = time.time() - t0
                    self.after(0, lambda d=done, e=el, m=(el/done)*(total-done): self._prog_step(d, total, e, m))
                    # 综合打分：自定义加权 + 人工验证 + 洁净连通 + 出口纯净度
                    score = (node_preference_bonus(node)
                             + (2 if node in verified_set else 0)
                             + (1 if r.get("clean") else 0)
                             + (r.get("purity") or 0) / 100.0)
                    if score > best_score:
                        best, best_score = node, score
                    # 知识库闭环（批次4-F）：扫描结论沉淀到 ip_knowledge.json
                    _ip = r.get("ip")
                    if _ip:
                        try:
                            if r.get("region_blocked"):
                                ip_purity.record_result(_ip, "AGENT_BLOCK",
                                                        note="scan region_blocked")
                            elif r.get("clean"):
                                ip_purity.record_result(_ip, "NET_OK",
                                                        note="scan clean %s" % time.strftime("%Y-%m-%d"))
                        except Exception:
                            pass
                    self.after(0, self.refresh_tree)
                with _STATE_LOCK:
                    merged_scan = dict(self.state_data.get("last_scan") or {})
                    merged_scan.update(results)
                    self.state_data["last_scan"] = merged_scan
                    if scope_snap == "us" and best:
                        self.state_data["recommended"] = best
                    save_state(self.state_data)
                self.after(0, lambda: self._prog_done("完成 %.0fs" % (time.time() - t0)))
                self.after(0, self.refresh_tree)
                self.after(0, lambda b=best: self.log(
                    "推荐节点: %s ｜ 扫描全程未动主组与目标程序出口（双击节点才会真正切换）"
                    % (b or "-")))
                # P1-9（2026-11-21）：如实复检当前环境，不再无条件绿灯——
                # 回到 UI 线程调度，不从工作线程直接触碰控件状态
                self.after(0, lambda: self.on_env_check(check_google=False))
            except Exception as e:
                self.after(0, lambda e=e: self.log("扫描出错: %s" % e))
            finally:
                self.scanning = False
                for b in (self.btn_scan, self.btn_env):
                    self.after(0, lambda b=b: b.configure(state="normal"))
        threading.Thread(target=work, daemon=True).start()

    def on_select(self, node=None):
        """记录当前选中/右键操作的节点名。"""
        if node is not None:
            self._sel_node = node

    def on_switch_selected(self, target=None):
        if self._sel_node:
            self._switch_to(self._sel_node, target=target)

    def on_assign_selected(self, target):
        self.on_switch_selected(target=target)

    def on_double_click(self, _e=None):
        self.on_switch_selected(target="ag")

    def on_right_click(self, node, event=None):
        """右键 = 弹出指派菜单（设为 Antigravity / 标记已验证）"""
        if node:
            self.on_select(node)
            if event is not None:
                try:
                    self._row_menu.tk_popup(event.x_root, event.y_root)
                finally:
                    self._row_menu.grab_release()
        return "break"

    def _switch_to(self, node, target=None):
        """切换 Antigravity 专用出口 (18026)：严格只绑定单节点，并清理 18026 旧存量长连接。"""
        def work():
            try:
                ok_bind, note = bind_listener_to_node(node, port=NF_ACC6_PORT)
                if ok_bind:
                    with _STATE_LOCK:
                        self.state_data["default_node"] = node
                        save_state(self.state_data, disk_node_wins=False)
                    self.ag_node = node
                    self._ag_exit_down = False
                    self.dead_nodes.discard(node)
                    self.after(0, self._update_bind_summary)
                    self.after(0, self.refresh_tree)
                    self.after(0, lambda n=node, nt=note: self._log_colored(
                        "已切换 Antigravity (18026) -> %s ｜ %s" % (n, nt), GREEN))
                    self.after(200, lambda: self.on_env_check(check_google=False))
                else:
                    self.after(0, lambda n=node, nt=note: self._log_colored(
                        "[Antigravity] 18026 绑定 %s 失败：%s（保持原绑定与主组不变）" % (n, nt), RED))
            except Exception as e:
                self.after(0, lambda e=e: self.log("切换失败: %s" % e))
        threading.Thread(target=work, daemon=True).start()

    # ---------- v7: 体检修复 / 代理扫描引导 ----------
    def on_doctor(self, recheck_left=1):
        """一键体检 + 自动修复（Verge 拉起等；带防重入锁与最大自动复检次数限制）。"""
        if getattr(self, "_doctor_running", False):
            return
        self._doctor_running = True
        self.btn_doctor.configure(state="disabled")

        def work():
            try:
                self.after(0, lambda: self.log("体检开始..."))
                ctx = dict(verge_running=verge_running, launch_verge=launch_verge,
                           find_pipe=lambda: __import__("launch_antigravity").find_pipe(),
                           api=api, find_main_group=find_main_group,
                           find_apps=find_apps,
                           test_current_exit=lambda **kw: test_current_exit(**{k: v for k, v in kw.items() if k != "check_google"}, check_google=False))
                try:
                    r = extras.run_doctor(ctx)
                except Exception as e:
                    self.after(0, lambda e=e: self.log("体检异常: %r" % e))
                    return
                all_statuses = [st for _, st, _ in r["checks"]]
                for item, st, detail in r["checks"]:
                    color = {"PASS": GREEN, "FAIL": RED, "WARN": YELLOW}.get(st, LABEL_2)
                    self.after(0, lambda i=item, s=st, d=detail, c=color: self._log_colored(
                        "[%s] %s — %s" % (s, i, d), c))
                # AGS-SPEC v1.2 追加：listener 就绪（FR-16）+ 指向独立性取样（FR-15）
                try:
                    ls_ok, ls_note = ensure_listener_alive(NF_ACC6_PORT)
                    all_statuses.append("PASS" if ls_ok else "FAIL")
                    self.after(0, lambda o=ls_ok, n=ls_note: self._log_colored(
                        "[%s] 专用 listener — %s" % ("PASS" if o else "FAIL", n),
                        GREEN if o else RED))
                except Exception as e:
                    all_statuses.append("WARN")
                    self.after(0, lambda e=e: self._log_colored(
                        "[WARN] listener 检查异常 %s" % str(e)[:60], YELLOW))
                try:
                    iv = egress_invariant()
                    iv_ok = bool(iv.get("ok"))
                    all_statuses.append("PASS" if iv_ok else "FAIL")
                    self.after(0, lambda i=iv: self._log_colored(
                        "[%s] 指向独立性 — %s（%s）"
                        % ("PASS" if i.get("ok") else "FAIL", i.get("detail"), i.get("via")),
                        GREEN if i.get("ok") else RED))
                except Exception as e:
                    all_statuses.append("WARN")
                    self.after(0, lambda e=e: self._log_colored(
                        "[WARN] 独立性取样异常 %s" % str(e)[:60], YELLOW))
                # 登录链路守卫：TUN 只读共存 / webview(按需) / 系统谷歌 PAC(按需) / 日常 Edge 洁净 / SwitchyOmega / hosts
                try:
                    proxied_now = _has_proxied_ag_running()
                    lg_checks = login_guard.verify(
                        require_webview_pac=proxied_now,
                        require_system_pac=proxied_now,
                    )
                    for name, ok, detail in lg_checks:
                        all_statuses.append("PASS" if ok else "WARN")
                        self.after(0, lambda n=name, o=ok, d=detail: self._log_colored(
                            "[%s] 登录链路-%s — %s" % ("PASS" if o else "WARN", n, d),
                            GREEN if o else YELLOW))
                    lg_bad = [n for n, o, _ in lg_checks if not o]
                    if lg_bad:
                        self.after(0, lambda c=len(lg_bad): self.log("登录链路有 %d 项可自动清理/对齐，修复中..." % c))
                        lg_fixes = login_guard.heal(
                            deploy_webview_pac=proxied_now,
                            deploy_system_pac=proxied_now,
                        )
                        for f in lg_fixes:
                            self.after(0, lambda x=f: self._log_colored("[FIX] %s" % x, GREEN))
                except Exception as e:
                    all_statuses.append("WARN")
                    self.after(0, lambda e=e: self._log_colored(
                        "[WARN] 登录链路检查异常 %s" % str(e)[:60], YELLOW))
                # 多账号凭据四处一致性检查（以 Windows 活跃凭据为真相自动修复本地偏离指针）
                try:
                    ac_ok, ac_detail, ac_healed = account_switcher.verify_account_alignment(auto_heal=True)
                    all_statuses.append("PASS" if ac_ok else "WARN")
                    if ac_healed:
                        self.after(0, lambda d=ac_detail: self._log_colored("[FIX] 账号指针对齐 — %s" % d, GREEN))
                    else:
                        self.after(0, lambda o=ac_ok, d=ac_detail: self._log_colored(
                            "[%s] 账号凭据一致性 — %s" % ("PASS" if o else "WARN", d),
                            GREEN if o else YELLOW))
                except Exception as e:
                    all_statuses.append("WARN")
                    self.after(0, lambda e=e: self._log_colored(
                        "[WARN] 账号凭据检查异常 %s" % str(e)[:60], YELLOW))
                # 静态路径防火墙残留检查（仅只读提示：若启用了旧规则会阻断单独启动 App）
                try:
                    fw = subprocess.run(
                        ["powershell", "-NoProfile", "-Command",
                         "@(Get-NetFirewallRule -DisplayName 'AGS-App-*' -ErrorAction SilentlyContinue).Count"],
                        capture_output=True, text=True, timeout=5,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                    cnt = int((fw.stdout or "0").strip() or 0)
                    if cnt > 0:
                        all_statuses.append("WARN")
                        self.after(0, lambda c=cnt: self._log_colored(
                            "[WARN] 检测到 %d 条旧版 AGS-App 防火墙规则；它会阻断单独直接启动 Antigravity App，建议执行 firewall_guard.ps1 -Remove 移除。" % c,
                            YELLOW))
                except Exception:
                    pass
                for fx in r["fixes"]:
                    self.after(0, lambda f=fx: self._log_colored("[FIX] %s" % f, GREEN))
                if r["fixes"] and recheck_left > 0:
                    next_left = recheck_left - 1
                    self.after(5200, lambda nl=next_left: (
                        self.log("修复后自动复检..."),
                        self.on_doctor(recheck_left=nl),
                    ))
                p_cnt = sum(1 for s in all_statuses if s == "PASS")
                f_cnt = sum(1 for s in all_statuses if s == "FAIL")
                w_cnt = sum(1 for s in all_statuses if s == "WARN")
                self.after(0, lambda pc=p_cnt, fc=f_cnt, wc=w_cnt: self.log(
                    "体检完成（共 %d 项）：%d PASS / %d FAIL / %d WARN" % (pc + fc + wc, pc, fc, wc)))
            finally:
                self._doctor_running = False
                self.after(0, lambda: self.btn_doctor.configure(state="normal"))
        threading.Thread(target=work, daemon=True).start()

    def on_doctor_silent(self):
        self.on_doctor(recheck_left=0)

    def _log_colored(self, msg, color):
        tag = "c%s" % color.lstrip("#")
        line = "[%s] %s" % (time.strftime("%H:%M:%S"), msg)
        self.logbox.configure(state="normal")
        inner = self.logbox._textbox  # CTkTextbox 内部原生 Text
        inner.tag_configure(tag, foreground=color)
        inner.insert("end", line + "\n", tag)
        self._trim_logbox()
        inner.see("end")
        self.logbox.configure(state="disabled")
        self._update_footer_log(line, color)

    def _first_run_guide(self):
        """首次引导: Verge/管道不通时扫描本机代理，找到则提示接入。

        P2（2026-11-21）：api 探测挪入工作线程，UI 线程不再等 PowerShell。"""
        def work():
            try:
                api("GET", "/version")
                return  # 链路正常, 无需引导
            except Exception:
                pass
            r = extras.scan_local_proxy()
            if r:
                self.after(0, lambda: self._log_colored(
                    "[引导] 检测到本机代理 %s:%d（%s）——请启动 Clash Verge 或检查订阅" %
                    (r["host"], r["port"], r["source"]), YELLOW))
            else:
                self.after(0, lambda: self._log_colored(
                    "[引导] 未检测到本机代理与 Verge——请先安装 Clash Verge 并导入订阅", YELLOW))
        threading.Thread(target=work, daemon=True).start()

    def on_mark_verified(self):
        node = self._sel_node
        if node:
            with _STATE_LOCK:
                if node not in self.state_data["verified"]:
                    self.state_data["verified"].append(node)
                    save_state(self.state_data)
                ip = (self.state_data.get("last_scan", {}).get(node, {}) or {}).get("ip")
            # 知识库闭环（批次4-F）：人工验证沉淀到 ip_knowledge.json——
            # 旧版 record_result 全项目无人调用，知识库不随使用成长
            if ip:
                try:
                    ip_purity.record_result(ip, "AGENT_PASS",
                                            note="panel-verified %s %s" % (node, time.strftime("%Y-%m-%d")))
                except Exception:
                    pass
            self.log("已标记验证: %s%s" % (node, ("（出口 %s）" % ip) if ip else ""))
            self.refresh_tree()

    def _sync_launch_buttons(self):
        if not self.apps:
            self.btn_app.configure(text="未找到 App", state="disabled")
        else:
            self.btn_app.configure(text="▶ 启动 " + self.apps[0]["label"].split()[-1])

    def _ask_yesno_sync(self, title, message):
        """在后台线程安全地向 UI 主线程请求弹窗确认。"""
        from tkinter import messagebox
        ev = threading.Event()
        ans = {"ok": False}
        def _show():
            try:
                ans["ok"] = bool(messagebox.askyesno(title, message, parent=self))
            except Exception:
                ans["ok"] = False
            finally:
                ev.set()
        self.after(0, _show)
        ev.wait(timeout=60)
        return ans["ok"]

    def _show_warn_sync(self, title, message):
        """在后台线程安全地向 UI 主线程弹出警告提示框。"""
        from tkinter import messagebox
        ev = threading.Event()
        def _show():
            try:
                messagebox.showwarning(title, message, parent=self)
            except Exception:
                pass
            finally:
                ev.set()
        self.after(0, _show)
        ev.wait(timeout=60)

    def launch_app(self, from_tray=False):
        """在后台线程执行单实例防裸连检查、门禁校验、安全选号切换与登录链路部署（断联绝不直连/换线）。"""
        if getattr(self, "_launching", False):
            return
        if not self.apps:
            self.apps = find_apps()
            self._sync_launch_buttons()
        if not self.apps:
            self.log("未找到 Antigravity App")
            return
        self._launching = True
        self.btn_app.configure(state="disabled")
        self.btn_acct.configure(state="disabled")
        targets = [self.apps[0]]
        group_snap = self.group
        want_acct = str(getattr(self, "_acct_selected", "") or "").strip()
        user_picked = bool(getattr(self, "_acct_user_picked", False))
        cur_active = str(getattr(self, "_acct_active", "") or "").strip()

        def _reset_picked_ui(new_sel=None, refresh=True):
            self._acct_user_picked = False
            if new_sel is not None:
                self._acct_selected = new_sel
            self._update_acct_button()
            if refresh:
                self._refresh_accounts_async()

        def work():
            try:
                # ---- 1. 单实例防吞没校验：若已有未走 18026 的 Antigravity 运行中，绝不允许直接唤起 ----
                unproxied = find_unproxied_antigravity_pids()
                if unproxied:
                    pids_s = ", ".join(str(pid) for pid, _ in unproxied)
                    self.after(0, lambda p=pids_s: self._log_colored(
                        "[阻断] 检测到单独运行中的 Antigravity (PID=%s)；因 Electron 单实例机制此时启动会被旧裸连窗口接管。"
                        % p, RED))
                    kill_ok = self._ask_yesno_sync(
                        "检测到裸连 Antigravity 正在运行",
                        "检测到单独启动的 Antigravity 进程 (PID: %s) 正在运行。\n"
                        "受单实例机制影响，直接启动会沿用旧窗口的直连/非隔离网络。\n\n"
                        "是否先结束旧进程，再通过面板 18026 严格隔离启动？" % pids_s,
                    )
                    if not kill_ok:
                        self.after(0, lambda: self.log("已取消启动：请先手动关闭原 Antigravity 窗口后再试"))
                        return
                    for pid, _ in unproxied:
                        try:
                            subprocess.run(
                                ["taskkill", "/F", "/PID", str(pid), "/T"],
                                capture_output=True, timeout=8,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                            )
                        except Exception:
                            pass
                    time.sleep(0.8)
                    if find_unproxied_antigravity_pids():
                        self.after(0, lambda: self._log_colored(
                            "[阻断] 未能关闭旧裸连进程，已中止启动以防 IP 混乱", RED))
                        return

                # ---- 2. 启动门禁（FR-12 / C5）：严格锁死 18026，节点断联绝不直连或自动换线 ----
                pf_ok, rep = preflight(
                    group=group_snap, check_google=False,
                    prefer_port=NF_ACC6_PORT, strict_port=True, require_us=False)
                for c in rep.get("checks", []):
                    self.after(0, lambda it=c["item"], ok=c["ok"], dt=c["detail"]: self.log(
                        "  门禁 %-18s %s  %s" % (it, "PASS" if ok else "FAIL", dt)))
                for w in rep.get("warnings", []):
                    self.after(0, lambda w=w: self.log("  提示 %s" % w))
                if not pf_ok:
                    self.after(0, lambda: self._log_colored(
                        "已阻断启动：18026 选定节点断联或未就绪（严禁改直连或自动换线），请检查或手动重选节点。", RED))
                    self.after(0, lambda: self.status_var.set("18026 出口未就绪，已阻断启动"))
                    return
                try:
                    eg = require_egress(
                        group=group_snap, prefer_port=NF_ACC6_PORT, strict_port=True)  # C6
                except Exception as e:
                    self.after(0, lambda e=e: self._log_colored("已阻断启动：%s" % e, RED))
                    self.after(0, lambda: self.status_var.set("出口未就绪，已阻断启动"))
                    return
                url = eg["url"]
                self.after(0, lambda u=url, r=eg.get("reason"): self.log("出口: %s（%s）" % (u, r)))
                if eg.get("binding_risk"):
                    self.after(0, lambda r=eg.get("reason"): self._log_colored(
                        "WARN: 出口绑定风险 —— %s" % r, YELLOW))

                # ---- 2.5 账号安全调度（门禁通过后才动作；未改选则 100% 零写入延续上次退出账号） ----
                need_acct_action = bool(
                    user_picked
                    and want_acct
                    and (
                        want_acct == account_switcher.NEW_LOGIN_SENTINEL
                        or (not cur_active)
                        or want_acct.lower() != cur_active.lower()
                    )
                )
                if not need_acct_action:
                    # 分支 A：默认不改动任何凭据与指针文件，与原启动流程完全一致
                    live_disp = account_switcher.get_active_account()
                    if live_disp:
                        self.after(0, lambda a=live_disp: self.log(
                            "[账号] 延续上次/当前账号: %s（未改动凭据）" % a))
                    else:
                        self.after(0, lambda: self.log("[账号] 本机当前未登录，按默认登录页启动（未改动凭据）"))
                elif want_acct == account_switcher.NEW_LOGIN_SENTINEL:
                    # 分支 B：新增/重新授权账号（严禁在 App 运行时清空活跃凭据）
                    if _has_proxied_ag_running() or find_unproxied_antigravity_pids():
                        self.after(0, lambda: self._log_colored(
                            "[阻断] Antigravity 正在运行，请先关闭当前窗口再使用「新增/重新授权账号」启动", RED))
                        self._show_warn_sync(
                            "请先关闭运行中的 Antigravity",
                            "检测到 Antigravity 正在运行中。\n\n"
                            "为防止破坏当前会话凭据，请先手动关闭 Antigravity 窗口，\n"
                            "再点击「启动 App」进入全新登录页。",
                        )
                        return
                    live_cur = account_switcher.get_active_account()
                    confirm_new = self._ask_yesno_sync(
                        "确认以全新登录页启动",
                        "即将以「新增/重新授权账号」模式启动 Antigravity。\n\n"
                        "启动前会强制备份当前账号凭据（%s）到本地账号库，再清空活跃凭据。\n"
                        "确认继续吗？" % (live_cur or "无活跃账号"),
                    )
                    if not confirm_new:
                        self.after(0, lambda: self.log("[账号] 已取消新增账号启动，原凭据未改动"))
                        return
                    cleaned_ls = account_switcher.wait_for_no_antigravity_ls(timeout=3.5)
                    if cleaned_ls:
                        self.after(0, lambda pids=cleaned_ls: self.log(
                            "[账号] 已等待并清理残余 language_server (PID=%s)" % ",".join(str(x) for x in pids)))
                    ok_cl, msg_cl = account_switcher.prepare_clean_login_launch()
                    if not ok_cl:
                        self.after(0, lambda m=msg_cl: self._log_colored("[账号] 阻断启动：%s" % m, RED))
                        return
                    self.after(0, lambda m=msg_cl: self._log_colored("[账号] %s" % m, GREEN))
                    self.after(0, lambda: _reset_picked_ui("", refresh=True))
                else:
                    # 分支 C：切换到用户预选的另一个已有账号
                    live_active = account_switcher.get_active_account()
                    if live_active and live_active.lower() == want_acct.lower():
                        # 期间外部（如 agy-minibar）已切到目标号，直接幂等放行
                        self.after(0, lambda a=live_active: self.log(
                            "[账号] 当前凭据已是 %s（无需切换）" % a))
                        self.after(0, lambda a=live_active: _reset_picked_ui(a, refresh=False))
                    else:
                        # 提前核验本地凭据库是否有该号有效 token，避免无意义弹窗
                        lib = account_switcher.load_accounts_library()
                        rec = next((
                            a for a in lib.get("accounts", [])
                            if isinstance(a, dict)
                            and str(a.get("email") or "").strip().lower() == want_acct.lower()
                        ), None)
                        if not rec or not account_switcher._is_token_valid(rec.get("token")):
                            self.after(0, lambda w=want_acct: self._log_colored(
                                "[账号] 阻断启动：%s 暂无本地 OAuth 凭据，请改选「新增/重新授权账号」登录后入库" % w, RED))
                            return
                        if _has_proxied_ag_running():
                            # App 已通过面板代理运行中：询问是否热切（防凭据脑裂）
                            hot_ok = self._ask_yesno_sync(
                                "Antigravity 正在运行 — 切换账号确认",
                                "检测到 Antigravity 已运行中（当前账号: %s）。\n\n"
                                "是否立即将运行中的账号热切换为 %s ？\n"
                                "（会自动备份当前凭据、写入目标账号并重启 language_server，无需关闭窗口，约 5~10 秒生效）\n\n"
                                "点「否」则取消本次操作，不改动任何凭据。"
                                % (live_active or cur_active or "未知", want_acct),
                            )
                            if not hot_ok:
                                self.after(0, lambda: self.log("[账号] 已取消切号：不改动当前运行中的账号凭据"))
                                return
                            ok_sw, _chg, msg_sw = account_switcher.switch_account_credentials(want_acct)
                            if not ok_sw:
                                self.after(0, lambda m=msg_sw: self._log_colored("[账号] 热切失败：%s" % m, RED))
                                return
                            killed = account_switcher.hot_restart_language_servers(want_acct)
                            self.after(0, lambda m=msg_sw, k=len(killed): self._log_colored(
                                "[账号] %s；已热重启 language_server（结束 %d 个旧进程，约 5~10 秒生效）"
                                % (m, k), GREEN))
                            self.after(0, lambda w=want_acct: _reset_picked_ui(w, refresh=True))
                            return
                        # 托盘右键触发且存在面板预选异号：防呆二次确认，避免误用遗忘的预选号
                        if from_tray:
                            tray_ok = self._ask_yesno_sync(
                                "托盘启动 — 切换账号确认",
                                "检测到代理面板此前预选了启动账号：%s\n"
                                "（当前上次登录账号为：%s）\n\n"
                                "确认切换为 %s 启动 Antigravity 吗？\n"
                                "点「否」将取消本次启动，不改动任何凭据。"
                                % (want_acct, live_active or "未登录", want_acct),
                            )
                            if not tray_ok:
                                self.after(0, lambda: self.log("[账号] 已取消托盘切号启动，原凭据未改动"))
                                return
                        # 兜底竞态校验：确保门禁耗时期间没有新冒出裸连进程
                        if find_unproxied_antigravity_pids():
                            self.after(0, lambda: self._log_colored(
                                "[阻断] 检测到新出现的裸连 Antigravity 进程，已中止切换与启动", RED))
                            return
                        # 等待刚关窗可能遗留的 Antigravity language_server 彻底退出，防临终回写旧 token
                        cleaned_ls = account_switcher.wait_for_no_antigravity_ls(timeout=3.5)
                        if cleaned_ls:
                            self.after(0, lambda pids=cleaned_ls: self.log(
                                "[账号] 已等待并清理残余 language_server (PID=%s)" % ",".join(str(x) for x in pids)))
                        # App 未运行：冷拉起前安全切换 Windows 凭据 + 同步三处指针
                        ok_sw, _chg, msg_sw = account_switcher.switch_account_credentials(want_acct)
                        if not ok_sw:
                            self.after(0, lambda m=msg_sw: self._log_colored("[账号] 阻断启动：%s" % m, RED))
                            return
                        self.after(0, lambda m=msg_sw: self._log_colored("[账号] %s" % m, GREEN))
                        self.after(0, lambda w=want_acct: _reset_picked_ui(w, refresh=True))

                # ---- 3. 按需部署登录链路（webview 严格 PAC + 系统谷歌 PAC 热挂载，国内直连不变且自动对齐） ----
                try:
                    lg = login_guard.heal_silent(
                        proxy=url,
                        deploy_webview_pac=True,
                        deploy_system_pac=True,
                    )
                    inet_now = login_guard._read_inet_settings()
                    self._last_inet_proxy_sig = (inet_now["proxy_enable"], inet_now["proxy_server"])
                    if lg.get("healed"):
                        self.after(0, lambda s=lg["summary"]: self.log("登录链路已就绪：%s" % s))
                    elif lg.get("failed"):
                        self.after(0, lambda s=lg["summary"]: self._log_colored(
                            "WARN: 登录链路存在待处理项：%s" % s, YELLOW))
                    else:
                        self.after(0, lambda s=lg["summary"]: self.log("登录链路就绪：%s" % s))
                    self.after(0, lambda u=url: self.log(
                        "提示：系统谷歌登录 PAC 已自动绑定 %s（国内网站仍直连；如需无痕独立环境可点「授权浏览器」）" % u))
                except Exception as e:
                    self.after(0, lambda e=e: self.log("WARN: 登录链路检查异常（不影响启动）: %s" % str(e)[:60]))

                # ---- 4. 构造进程级隔离环境与启动参数（禁本机 DNS/QUIC/非代理 UDP） ----
                env = build_ag_launch_env(url)
                for a in targets:
                    exe = a["path"]
                    if os.path.exists(exe):
                        args = build_ag_launch_args(exe, url)
                        subprocess.Popen(args, cwd=os.path.dirname(exe), env=env,
                                         creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP)
                        self._managed_ag_launched = True
                        self.after(0, lambda ex=exe: self._log_colored(
                            "已启动 %s（18026 严格进程隔离｜禁直连/DNS泄露/TUN劫持）" % os.path.basename(ex), GREEN))
                        self.after(1000, self.refresh_status)
                    else:
                        self.after(0, lambda ex=exe: self.log("找不到: %s" % ex))
            except Exception as e:
                self.after(0, lambda e=e: self.log("启动异常: %r" % e))
            finally:
                self._launching = False
                self.after(0, lambda: self.set_launch_enabled(self.env_ok))
                self.after(0, lambda: self.btn_acct.configure(state="normal"))
        threading.Thread(target=work, daemon=True).start()

    @staticmethod
    def _extract_clipboard_auth_url(raw_text):
        """从剪贴板提取 Google / Antigravity OAuth 授权或验证链接（防止打开普通非授权链接）。"""
        s = str(raw_text or "").strip()
        if not s or "\n" in s or len(s) > 4096:
            return None
        if not re.match(r"^https://[^\s]+$", s, re.I):
            return None
        try:
            import urllib.parse as _up
            host = (_up.urlparse(s).hostname or "").lower()
        except Exception:
            return None
        if (
            host in ("accounts.google.com", "myaccount.google.com", "gds.google.com",
                     "antigravity.google", "auth.cloud.google", "accounts.youtube.com")
            or host.endswith(".google.com")
            or host.endswith(".google")
            or host.endswith(".goog")
            or host.endswith(".googleapis.com")
            or host == "recaptcha.net"
            or host.endswith(".recaptcha.net")
        ):
            return s
        return None

    def launch_auth_browser_ui(self):
        """一键启动全流量锁死 18026 的独立授权浏览器沙箱（自动接管剪贴板中的 OAuth 授权链接，开 TUN 亦不串线）。"""
        if getattr(self, "_launching_auth", False):
            return
        self._launching_auth = True
        self.btn_auth.configure(state="disabled")
        group_snap = self.group
        clip_url = None
        try:
            clip_url = self._extract_clipboard_auth_url(self.clipboard_get())
        except Exception:
            clip_url = None
        target_url = clip_url or "https://accounts.google.com/"

        def work():
            try:
                pf_ok, rep = preflight(
                    group=group_snap, check_google=False,
                    prefer_port=NF_ACC6_PORT, strict_port=True, require_us=False)
                if not pf_ok:
                    fails = [c["detail"] for c in rep.get("checks", []) if not c["ok"]]
                    self.after(0, lambda fs="；".join(fails): self._log_colored(
                        "[授权浏览器] 已阻断启动：18026 选定节点断联或未就绪（%s）" % fs, RED))
                    return
                eg = require_egress(
                    group=group_snap, prefer_port=NF_ACC6_PORT, strict_port=True)
                ok_l, detail = launch_auth_browser(port=NF_ACC6_PORT, url=target_url)
                if ok_l:
                    if clip_url:
                        self.after(0, lambda d=detail, n=eg.get("proxy"): self._log_colored(
                            "[授权浏览器] 已自动载入剪贴板谷歌授权链接 -> %s ｜ 锁定节点=%s（完成后将自动回调 Antigravity）"
                            % (d, n), GREEN))
                    else:
                        self.after(0, lambda d=detail, n=eg.get("proxy"): self._log_colored(
                            "[授权浏览器] 已启动：%s ｜ 锁定节点=%s（如需完成 OAuth/验证回调，可先复制弹窗 URL 再点本按钮，或直接粘贴到地址栏）"
                            % (d, n), GREEN))
                else:
                    self.after(0, lambda d=detail: self._log_colored("[授权浏览器] 启动失败：%s" % d, RED))
            except Exception as e:
                self.after(0, lambda e=e: self._log_colored("[授权浏览器] 启动异常: %r" % e, RED))
            finally:
                self._launching_auth = False
                self.after(0, lambda: self.btn_auth.configure(state="normal"))
        threading.Thread(target=work, daemon=True).start()


def _acquire_single_instance_mutex():
    """Windows 单实例互斥锁：防止误双击快捷方式多开多个托盘面板互踩配置。"""
    if os.name != "nt":
        return object()
    try:
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        h = k32.CreateMutexW(None, False, "Local\\AntigravityProxyPanel_SingleInstance")
        if h and ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            k32.CloseHandle(h)
            return None
        return h or object()
    except Exception:
        return object()


_WIN_CTRL_HANDLER_REF = None
_WIN_WNDPROC_REF = None


def _cleanup_pac_on_shutdown():
    try:
        login_guard.restore_system_pac()
        login_guard.restore_edge_pac()
    except Exception:
        pass


def _start_win_endsession_watcher():
    """在 pythonw.exe 无控制台进程下，通过隐藏顶级窗口接收 WM_QUERYENDSESSION / WM_ENDSESSION，
    确保 Windows 关机/注销时可靠卸载 18029 系统 AutoConfigURL（补齐 SetConsoleCtrlHandler 盲区）。"""
    global _WIN_WNDPROC_REF
    if os.name != "nt":
        return

    def _run():
        global _WIN_WNDPROC_REF
        try:
            import ctypes
            from ctypes import wintypes
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

            LRESULT = ctypes.c_ssize_t
            WPARAM = ctypes.c_size_t
            LPARAM = ctypes.c_ssize_t
            WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

            user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
            user32.DefWindowProcW.restype = LRESULT
            kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
            kernel32.GetModuleHandleW.restype = wintypes.HMODULE

            class WNDCLASSW(ctypes.Structure):
                _fields_ = [
                    ("style", wintypes.UINT),
                    ("lpfnWndProc", WNDPROC),
                    ("cbClsExtra", ctypes.c_int),
                    ("cbWndExtra", ctypes.c_int),
                    ("hInstance", wintypes.HINSTANCE),
                    ("hIcon", wintypes.HICON),
                    ("hCursor", wintypes.HANDLE),
                    ("hbrBackground", wintypes.HBRUSH),
                    ("lpszMenuName", wintypes.LPCWSTR),
                    ("lpszClassName", wintypes.LPCWSTR),
                ]

            WM_QUERYENDSESSION = 0x0011
            WM_ENDSESSION = 0x0016

            def _proc(hwnd, msg, wparam, lparam):
                if msg == WM_QUERYENDSESSION:
                    _cleanup_pac_on_shutdown()
                    return 1
                if msg == WM_ENDSESSION and wparam:
                    _cleanup_pac_on_shutdown()
                    return 0
                return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

            _WIN_WNDPROC_REF = WNDPROC(_proc)
            hinst = kernel32.GetModuleHandleW(None)
            cls_name = "AGSProxyPanelShutdownWatcher_%d" % os.getpid()

            wc = WNDCLASSW()
            wc.lpfnWndProc = _WIN_WNDPROC_REF
            wc.hInstance = hinst
            wc.lpszClassName = cls_name

            user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
            user32.RegisterClassW.restype = wintypes.ATOM
            if not user32.RegisterClassW(ctypes.byref(wc)):
                return

            user32.CreateWindowExW.argtypes = [
                wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
            ]
            user32.CreateWindowExW.restype = wintypes.HWND
            hwnd = user32.CreateWindowExW(
                0, cls_name, "AGS Shutdown Watcher", 0,
                0, 0, 0, 0, None, None, hinst, None,
            )
            if not hwnd:
                return

            msg = wintypes.MSG()
            user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
            user32.GetMessageW.restype = wintypes.BOOL
            user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
            user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception:
            pass

    threading.Thread(target=_run, name="ags-endsession-watcher", daemon=True).start()


def _install_win_shutdown_hook():
    """注册 Windows 关机/注销/控制台关闭双重兜底钩子，在异常结束前卸载系统 PAC。"""
    global _WIN_CTRL_HANDLER_REF
    if os.name != "nt":
        return
    _start_win_endsession_watcher()
    try:
        import ctypes
        HANDLER = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)

        def _on_ctrl(ctrl_type):
            if ctrl_type in (0, 2, 5, 6):  # CTRL_C, CTRL_CLOSE, CTRL_LOGOFF, CTRL_SHUTDOWN
                _cleanup_pac_on_shutdown()
            return 0

        _WIN_CTRL_HANDLER_REF = HANDLER(_on_ctrl)
        ctypes.WinDLL("kernel32", use_last_error=True).SetConsoleCtrlHandler(_WIN_CTRL_HANDLER_REF, True)
    except Exception:
        pass


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        p = Panel()
        p.after(600, p._to_tray)
        p.after(1300, p._restore)
        p.after(2200, p._really_quit)
        p.mainloop()
        print("SELFTEST OK")
    else:
        _single_mutex = _acquire_single_instance_mutex()
        if _single_mutex is None:
            sys.exit(0)
        _install_win_shutdown_hook()
        import atexit
        def _atexit_cleanup():
            if "--selftest" in sys.argv:
                return
            try:
                login_guard.restore_system_pac()
                login_guard.restore_edge_pac()
                if not _has_proxied_ag_running():
                    login_guard.cleanup_pac()
            except Exception:
                pass
        atexit.register(_atexit_cleanup)
        try:
            Panel().mainloop()
        except Exception:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "panel_crash.log"), "w", encoding="utf-8") as f:
                import traceback
                traceback.print_exc(file=f)
