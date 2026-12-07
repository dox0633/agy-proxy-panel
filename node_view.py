# -*- coding: utf-8 -*-
"""节点视图组件与托盘图标生成（2026-11-29 样式 1 · 极简卡片版）
  - NodeCard       : 极简高呼吸感卡片（节点名 + 中文直白状态胶囊 + 类型/IP/延迟 + 实时流量或悬停切换按钮）
  - NodeDeck       : 两段式直观布局 —— 可用节点置顶（锁定节点首位），不可用/失败节点默认折叠收起
  - make_tray_icon : 透明底 4x 超采样抗锯齿「悬浮星环」托盘图标，随使用中/空闲/断联切换状态灯
纯 UI 组件：不做任何网络 IO，全部数据由主面板传入。
"""
import re
import tkinter as tk
import customtkinter as ctk

# ---- 克制深色调色板（黑白灰 + 仅绿/红/黄语义色）----
BG = "#0B0B0E"
CARD = "#151519"
CARD_TILE = "#1B1B20"
CARD_HOVER = "#23232A"
CARD_BORDER = "#2B2B32"
CARD_HOVER_BORDER = "#43434E"
CARD2 = "#26262C"
LABEL = "#FFFFFF"
LABEL_2 = "#8E8E93"
LABEL_3 = "#C7C7CC"
MUTED = "#636366"
BLUE = "#0A84FF"
GREEN = "#30D158"
GREEN_SOFT = "#A1D4B4"
RED = "#FF453A"
RED_SOFT = "#FF6961"
YELLOW = "#FFD60A"
ORANGE = "#FF9F0A"

FONT_UI = "Microsoft YaHei UI"
FONT_MONO = "Cascadia Code"

# 节点类型关键词（仅用于卡片副标题纯文字标注，不引入花哨色块）
KIND_RULES = [
    (r"自建|GCP", "自建 GCP"),
    (r"手机|移动|Mobile", "移动代理"),
    (r"家宽|住宅|Resi", "住宅家宽"),
    (r"CN2|IPLC|IEPL|专线|GIA", "专线"),
]

_FLAG_RE = re.compile("^([\U0001F1E6-\U0001F1FF]{2})\\s*")


def blend(fg, bg, alpha):
    """把 fg 以 alpha 不透明度叠到 bg 上，返回 #RRGGBB（Tk 不支持透明色）。"""
    f = [int(fg[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(bg[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02X%02X%02X" % tuple(round(fc * alpha + bc * (1 - alpha)) for fc, bc in zip(f, b))


def split_name(full):
    """去掉旗帜，返回 (地区码, 完整节点名)。例：'🇺🇸 示例节点 01' -> ('US', '示例节点 01')"""
    m = _FLAG_RE.match(full or "")
    if m:
        code = "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in m.group(1))
        return code, full[m.end():]
    return "", (full or "")


def classify_kind(full):
    """返回简洁的中文类型短名，供卡片副标题纯文字展示。"""
    for pat, label in KIND_RULES:
        if re.search(pat, full or "", re.I):
            return label
    region, _ = split_name(full)
    return ("%s 节点" % region) if region else "代理节点"


def fmt_rate(bps):
    bps = float(bps or 0)
    if bps < 1024:
        return "%dB" % bps
    if bps < 1024 * 1024:
        return "%.1fK" % (bps / 1024)
    return "%.1fM" % (bps / 1024 / 1024)


def _is_desc(w, root):
    while w is not None:
        if w is root:
            return True
        w = getattr(w, "master", None)
    return False


def _bind_tree(widget, seq, func, exclude=()):
    """把事件绑到 widget 及其子孙（跳过指定按钮以免抢占独立点击，且不重复绑 CTkLabel 内部层）。"""
    if widget in exclude:
        return
    widget.bind(seq, func, add="+")
    is_ctk = isinstance(widget, ctk.CTkBaseClass)
    if is_ctk and not isinstance(widget, ctk.CTkFrame):
        return
    skip = getattr(widget, "_canvas", None) if is_ctk else None
    for ch in widget.winfo_children():
        if ch is not skip:
            _bind_tree(ch, seq, func, exclude=exclude)


# =====================================================================
#  托盘图标：透明底 4x 超采样抗锯齿「悬浮星环」+ 右下三态状态灯
# =====================================================================
def make_tray_icon(state="idle", size=64):
    """使用 Pillow 4x 超采样生成透明底抗锯齿托盘图标。
    state: 'live'（亮绿灯） | 'idle'（浅绿灯） | 'down'（红灯） | 'none'（灰灯）
    """
    from PIL import Image, ImageDraw

    S = 256
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))

    # 1. 倾斜反重力轨道环（独立图层绘制水平椭圆后旋转 -26° 合成，抗锯齿平滑）
    orbit = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    od = ImageDraw.Draw(orbit)
    od.ellipse((18, 86, 238, 174), outline=(88, 198, 255, 240), width=18)
    orbit = orbit.rotate(26, resample=Image.Resampling.BICUBIC, center=(128, 130))
    img.alpha_composite(orbit)

    # 2. 渐变质感球核（蓝青径向叠层）
    d = ImageDraw.Draw(img)
    d.ellipse((80, 80, 176, 176), fill=(10, 132, 255, 255))
    d.ellipse((86, 84, 166, 164), fill=(56, 172, 255, 230))
    d.ellipse((94, 90, 146, 142), fill=(120, 218, 255, 200))
    d.ellipse((102, 96, 124, 118), fill=(255, 255, 255, 175))

    # 3. 轨道前景弧（轻微掠过球核底部营造环绕立体感）
    fg_arc = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    fd = ImageDraw.Draw(fg_arc)
    fd.arc((18, 86, 238, 174), start=15, end=165, fill=(100, 212, 255, 250), width=18)
    fg_arc = fg_arc.rotate(26, resample=Image.Resampling.BICUBIC, center=(128, 130))
    img.alpha_composite(fg_arc)

    # 4. 右下角状态灯（带深色分离环，深浅任务栏皆醒目）
    dot_color = {
        "live": (48, 209, 88, 255),
        "idle": (161, 212, 180, 255),
        "down": (255, 69, 58, 255),
        "none": (142, 142, 147, 255),
    }.get(state, (161, 212, 180, 255))
    d = ImageDraw.Draw(img)
    d.ellipse((160, 160, 248, 248), fill=(14, 14, 18, 245))
    d.ellipse((172, 172, 236, 236), fill=dot_color)

    return img.resize((size, size), Image.Resampling.LANCZOS)


# =====================================================================
#  样式 1 · 极简节点卡片
# =====================================================================
class NodeCard(ctk.CTkFrame):
    H = 98

    def __init__(self, master, name, owner):
        super().__init__(master, height=self.H, width=220, corner_radius=11,
                         border_width=1, fg_color=CARD_TILE, border_color=CARD_BORDER)
        self.pack_propagate(False)
        self.name = name
        self.owner = owner
        _, self.short = split_name(name)
        self.kind = classify_kind(name)
        self._hover = False
        self._role = None
        self._dim = False
        self._cache = {}
        self._btn_shown = False

        # 第 1 行：完整节点名 + 右侧中文状态胶囊
        r1 = ctk.CTkFrame(self, fg_color="transparent")
        r1.pack(fill="x", padx=12, pady=(10, 0))
        self.badge = ctk.CTkLabel(r1, text="", height=20, corner_radius=10,
                                  font=(FONT_UI, 11, "bold"), text_color=LABEL_3, fg_color=CARD2)
        self.badge.pack(side="right", padx=(6, 0))
        self.nm = ctk.CTkLabel(r1, text=self.short, height=22, anchor="w",
                               font=(FONT_UI, 13, "bold"), text_color=LABEL, fg_color="transparent")
        self.nm.pack(side="left", fill="x", expand=True)

        # 第 2 行：类型 · IP（左） + 延迟（右）
        r2 = ctk.CTkFrame(self, fg_color="transparent")
        r2.pack(fill="x", padx=12, pady=(4, 0))
        self.dl = ctk.CTkLabel(r2, text="-", height=18, anchor="e",
                               font=(FONT_MONO, 12, "bold"), text_color=LABEL_2, fg_color="transparent")
        self.dl.pack(side="right", padx=(8, 0))
        self.sub = ctk.CTkLabel(r2, text=self.kind, height=18, anchor="w",
                                font=(FONT_UI, 11), text_color=LABEL_2, fg_color="transparent")
        self.sub.pack(side="left", fill="x", expand=True)

        # 细分割线
        self.sep = ctk.CTkFrame(self, height=1, fg_color="#26262D")
        self.sep.pack(fill="x", padx=12, pady=(7, 0))

        # 第 3 行：实时流量 / 机构 + 右侧悬停「切换」按钮或速率
        r3 = ctk.CTkFrame(self, fg_color="transparent")
        r3.pack(fill="x", padx=12, pady=(5, 0))
        self.btn_sw = ctk.CTkButton(
            r3, text="切换", width=46, height=22, corner_radius=6,
            font=(FONT_UI, 11, "bold"), fg_color=BLUE, hover_color="#2E96FF",
            text_color=LABEL, command=lambda: self.owner._card_activate(self.name))
        self.foot_r = ctk.CTkLabel(r3, text="", height=20, anchor="e",
                                   font=(FONT_MONO, 11), text_color=MUTED, fg_color="transparent")
        self.foot_r.pack(side="right")
        self.foot_l = ctk.CTkLabel(r3, text="-", height=20, anchor="w",
                                   font=(FONT_UI, 11), text_color=LABEL_2, fg_color="transparent")
        self.foot_l.pack(side="left", fill="x", expand=True)

        # 绑定点击/双击/右键/悬停（排除切换按钮自身免抢点击）
        _bind_tree(self, "<Button-1>", lambda e: self.owner._card_select(self.name), exclude=(self.btn_sw,))
        _bind_tree(self, "<Double-1>", lambda e: self.owner._card_activate(self.name), exclude=(self.btn_sw,))
        _bind_tree(self, "<Button-3>", lambda e: self.owner._card_menu(self.name, e))
        _bind_tree(self, "<Enter>", self._on_enter)
        _bind_tree(self, "<Leave>", self._on_leave)

    def _on_enter(self, _e=None):
        if not self._hover:
            self._hover = True
            self._restyle()

    def _on_leave(self, _e=None):
        def check():
            try:
                w = self.winfo_containing(*self.winfo_pointerxy())
            except Exception:
                w = None
            if not _is_desc(w, self) and self._hover:
                self._hover = False
                self._restyle()
        self.after(30, check)

    def _set(self, widget, key, **kw):
        ck = (id(widget), key)
        val = tuple(sorted(kw.items()))
        if self._cache.get(ck) != val:
            self._cache[ck] = val
            widget.configure(**kw)

    def apply(self, item, role, dim=False, usage=None, last_ago="", mismatch=None):
        """role: 'live' | 'idle' | 'down' | None"""
        self._item = item
        self._role = role
        self._dim = dim
        self._usage = usage or {}
        self._last_ago = last_ago
        self._mismatch = mismatch
        self._restyle()

    def _restyle(self):
        item = getattr(self, "_item", {})
        role = self._role
        dim = self._dim and not self._hover
        level = item.get("level", "none")

        # 卡片底色与边框（克制：仅绿/红/中性灰）
        if role == "live":
            fg, border = blend(GREEN, CARD_TILE, 0.12), blend(GREEN, CARD_TILE, 0.78)
        elif role == "down":
            fg, border = blend(RED, CARD_TILE, 0.12), blend(RED, CARD_TILE, 0.78)
        elif role == "idle":
            fg, border = blend(GREEN, CARD_TILE, 0.05), blend(GREEN, CARD_TILE, 0.48)
        else:
            fg = CARD_HOVER if self._hover else (blend(BG, CARD_TILE, 0.32) if dim else CARD_TILE)
            border = CARD_HOVER_BORDER if self._hover else CARD_BORDER

        self._set(self, "frame", fg_color=fg, border_color=border)
        self._set(self.sep, "sep", fg_color=blend("#FFFFFF", fg, 0.09 if role else 0.06))

        # 标题名称
        self._set(self.nm, "nm", text_color=LABEL_2 if dim else LABEL)

        # 中文直白状态胶囊
        if role == "live":
            b_txt, b_col, b_bg = " ● 使用中 ", GREEN, blend(GREEN, fg, 0.18)
        elif role == "idle":
            b_txt, b_col, b_bg = " ○ 已锁定 · 空闲 ", GREEN_SOFT, blend(GREEN, fg, 0.12)
        elif role == "down":
            b_txt, b_col, b_bg = " ● 已锁定 · 断联 ", RED, blend(RED, fg, 0.18)
        elif level == "ok":
            b_txt, b_col, b_bg = " ✓ 已验证 ", LABEL_3, blend("#FFFFFF", fg, 0.09)
        elif level == "maybe":
            b_txt, b_col, b_bg = " 可用 ", YELLOW, blend(YELLOW, fg, 0.14)
        elif level == "none":
            b_txt, b_col, b_bg = " 未测 ", LABEL_2, blend("#FFFFFF", fg, 0.06)
        else:
            b_txt, b_col, b_bg = " 不可用 ", RED_SOFT, blend(RED, fg, 0.12)
        self._set(self.badge, "badge", text=b_txt, text_color=b_col, fg_color=b_bg)

        # 第 2 行：类型 · IP 与 延迟
        ip = item.get("ip") or "-"
        sub_txt = "%s · %s" % (self.kind, ip) if ip != "-" else self.kind
        self._set(self.sub, "sub", text=sub_txt, text_color=MUTED if dim else LABEL_2)

        d = item.get("delay")
        dead = item.get("dead")
        if d:
            dcol = GREEN if d < 220 else (YELLOW if d < 300 else ORANGE)
            dtxt = "%d ms" % d
        else:
            dcol = RED if dead else MUTED
            dtxt = "超时" if dead else "-"
        self._set(self.dl, "dl", text=dtxt, text_color=MUTED if (dim and d) else dcol)

        # 第 3 行：使用中显示实时流量，否则显示机构 + 悬停切换按钮
        is_locked = role in ("live", "idle", "down")
        show_sw = (not is_locked) and self._hover

        if role == "live":
            cnt = self._usage.get("count", 0)
            rate_s = "↓%s ↑%s /s" % (fmt_rate(self._usage.get("down")), fmt_rate(self._usage.get("up")))
            if self._mismatch:
                fl = "⚠ 流量走 %s" % split_name(self._mismatch)[1]
                fl_col = YELLOW
            else:
                fl = "%d 条活跃连接" % cnt
                fl_col = GREEN
            fr, fr_col = rate_s, GREEN_SOFT
        elif role == "down":
            fl, fl_col = "无响应，已阻断启动，请重选", RED_SOFT
            fr, fr_col = "当前出口", RED_SOFT
        elif role == "idle":
            ago = self._last_ago or "本次未见"
            fl, fl_col = "最近通信: %s" % ago, LABEL_2
            fr, fr_col = "当前出口", GREEN_SOFT
        else:
            org = item.get("org") or "-"
            if len(org) > 22:
                org = org[:21] + "…"
            if item.get("verge"):
                org = "%s · Verge" % org if org != "-" else "Verge 主组"
            fl, fl_col = org, MUTED if dim else LABEL_2
            fr, fr_col = "", MUTED

        self._set(self.foot_l, "fl", text=fl, text_color=fl_col)
        if show_sw:
            if not self._btn_shown:
                self.foot_r.pack_forget()
                self.btn_sw.pack(side="right", padx=(6, 0), before=self.foot_l)
                self._btn_shown = True
        else:
            if self._btn_shown:
                self.btn_sw.pack_forget()
                self.foot_r.pack(side="right", before=self.foot_l)
                self._btn_shown = False
            self._set(self.foot_r, "fr", text=fr, text_color=fr_col)

    def pulse(self, phase):
        if self._role == "live":
            fg = blend(GREEN, CARD_TILE, 0.12)
            self.badge.configure(text_color=GREEN if phase else blend(GREEN, fg, 0.55))


# =====================================================================
#  样式 1 · 两段式卡片容器（可用置顶 + 失效默认折叠）
# =====================================================================
class NodeDeck(ctk.CTkScrollableFrame):
    GAP = 10

    def __init__(self, master, on_select, on_activate, on_menu, height=320):
        super().__init__(master, fg_color="transparent", height=height, corner_radius=0,
                         scrollbar_button_color=CARD2, scrollbar_button_hover_color="#3A3A42")
        self.on_select = on_select
        self.on_activate = on_activate
        self.on_menu = on_menu
        self.cards = {}
        self._ok_names = []
        self._fail_names = []
        self._show_failed = False
        self._cols = 0
        self._struct = None
        self._live_name = None

        # 折叠按钮（仅在存在不可用节点时网格放置）
        self.fold_btn = ctk.CTkButton(
            self, text="", height=32, corner_radius=9, anchor="w",
            font=(FONT_UI, 12), fg_color="#121216", hover_color="#1B1B22",
            border_width=1, border_color="#26262E", text_color=LABEL_2,
            command=self._toggle_failed)
        self._empty_lbl = ctk.CTkLabel(
            self, text="暂无可用节点 — 可点击下方展开全部节点，或点顶栏「维护 → 扫描节点」",
            font=(FONT_UI, 12), text_color=LABEL_2)
        self.bind("<Configure>", self._on_resize, add="+")

    def _card_select(self, name):
        self.on_select(name)

    def _card_activate(self, name):
        self.on_activate(name)

    def _card_menu(self, name, event):
        self.on_menu(name, event)
        return "break"

    def _toggle_failed(self):
        self._show_failed = not self._show_failed
        self._update_fold_text()
        self._relayout(force=True)

    def _update_fold_text(self):
        n = len(self._fail_names)
        arrow = "▾" if self._show_failed else "▸"
        hint = "点击收起" if self._show_failed else "默认折叠，点击展开"
        self.fold_btn.configure(text="  %s  不可用 / 探测失败节点（%d 个）    ·    %s" % (arrow, n, hint))

    def _calc_cols(self):
        sc = ctk.ScalingTracker.get_widget_scaling(self)
        avail = self.winfo_width()
        if avail < 50:
            avail = int(840 * sc)
        # 每张卡片最小 250px，宽屏 3 列，窄屏自动 2 列，确保完整节点名不截断
        return max(2, min(3, avail // max(int(250 * sc), 1)))

    def _on_resize(self, _e=None):
        if getattr(self, "_resize_job", None):
            self.after_cancel(self._resize_job)
        self._resize_job = self.after(120, self._relayout)

    def _relayout(self, force=False):
        if not self.winfo_exists():
            return
        cols = self._calc_cols()
        if not force and cols == self._cols:
            return
        self._cols = cols

        # 清理全部 grid 布局位
        for c in self.cards.values():
            c.grid_forget()
        self.fold_btn.grid_forget()
        self._empty_lbl.grid_forget()

        for c in range(3):
            self.columnconfigure(c, weight=1 if c < cols else 0, uniform="ncard" if c < cols else "")

        row = 0
        if self._ok_names:
            for i, name in enumerate(self._ok_names):
                r, c = row + i // cols, i % cols
                self.cards[name].grid(
                    row=r, column=c, sticky="ew",
                    padx=(0 if c == 0 else self.GAP // 2, 0 if c == cols - 1 else self.GAP // 2),
                    pady=(0, self.GAP))
            row += (len(self._ok_names) + cols - 1) // cols
        else:
            self._empty_lbl.grid(row=row, column=0, columnspan=cols, sticky="w", pady=(12, 16))
            row += 1

        if self._fail_names:
            self._update_fold_text()
            self.fold_btn.grid(row=row, column=0, columnspan=cols, sticky="ew", pady=(4, self.GAP))
            row += 1
            if self._show_failed:
                for i, name in enumerate(self._fail_names):
                    r, c = row + i // cols, i % cols
                    self.cards[name].grid(
                        row=r, column=c, sticky="ew",
                        padx=(0 if c == 0 else self.GAP // 2, 0 if c == cols - 1 else self.GAP // 2),
                        pady=(0, self.GAP))

    def set_data(self, items, locked=None, active_state="idle", usage=None,
                 last_ago="", mismatch=None, verge=None):
        """按「可用置顶（锁定首位） + 不可用默认折叠」渲染卡片。"""
        ok_items, fail_items = [], []
        for it in items:
            it_copy = dict(it)
            it_copy["verge"] = bool(verge and it["name"] == verge and it["name"] != locked)
            if it["name"] == locked or it.get("level") != "fail":
                ok_items.append(it_copy)
            else:
                fail_items.append(it_copy)
        # 锁定节点始终排在可用区第一位
        ok_items.sort(key=lambda x: (0 if x["name"] == locked else 1))

        ok_names = [it["name"] for it in ok_items]
        fail_names = [it["name"] for it in fail_items]
        all_names = ok_names + fail_names
        struct = (tuple(ok_names), tuple(fail_names))

        if struct != self._struct:
            self._struct = struct
            # 增量增删卡片，减少闪烁
            keep = set(all_names)
            for old in list(self.cards.keys()):
                if old not in keep:
                    self.cards.pop(old).destroy()
            for n in all_names:
                if n not in self.cards:
                    self.cards[n] = NodeCard(self, n, self)
            self._ok_names = ok_names
            self._fail_names = fail_names
            self._relayout(force=True)

        self._live_name = locked if active_state == "live" else None
        for it in ok_items:
            role = active_state if (locked and it["name"] == locked and active_state in ("live", "idle", "down")) else None
            self.cards[it["name"]].apply(it, role=role, dim=False, usage=usage,
                                         last_ago=last_ago, mismatch=mismatch)
        for it in fail_items:
            self.cards[it["name"]].apply(it, role=None, dim=True)

        return len(ok_items), len(fail_items)

    def pulse(self, phase):
        card = self.cards.get(self._live_name)
        if card is not None:
            card.pulse(phase)
