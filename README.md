# agy-proxy-panel

Antigravity App 的专属代理控制面板（Windows）—— 配合 **Clash Verge Rev (mihomo)**，通过**进程级定向注入 + 独立 listener 端口锁定**实现「应用级独立出口隔离」，不修改系统全局代理、不强制开关 TUN，不影响本机其他软件的日常网络。

![python](https://img.shields.io/badge/python-3.10%2B-blue) ![platform](https://img.shields.io/badge/platform-Windows-lightgrey) ![license](https://img.shields.io/badge/license-MIT-green)

> **零节点 / 零凭据声明**：本仓库仅包含客户端控制面板源码，**不含任何代理节点、订阅链接、密钥或账号凭据**；运行时完全读取你本机 Clash Verge Rev 中自行导入的订阅节点。

## 核心特性

- **进程级定向代理隔离**：启动 Antigravity 时仅对目标进程注入环境变量（`HTTP_PROXY` / `HTTPS_PROXY` / `GRPC_PROXY`）、Chromium 代理与防 DNS/WebRTC/QUIC 泄露参数，以及 Node `fetch` 代理桥接（`ide_proxy_bootstrap.js`），不改动 Windows 全局代理设置。
- **独立监听端口单节点钉死（18026）**：选中节点后自动向 mihomo 注入/更新本地 `127.0.0.1:18026` 专用 `mixed` listener，并与 Clash Verge 主策略组与 TUN 状态和平共存、互不干扰；内置轻量看门狗感知订阅重载并自动恢复端口绑定。
- **节点筛选、测速与出口纯净度实测**：自动读取 mihomo 主选择组（默认筛选美区节点，可切换全部节点），支持逐节点独立扫描出口 IP、国家/ASN 纯净度与 Google/Gemini 可达性，并将实测结果沉淀到本地 `ip_knowledge.json`。
- **登录链路守卫（`login_guard.py`）**：自动检测裸连冲突进程，并按需通过本地 PAC 对齐 Google OAuth 登录域，防止登录态与主程序出口分裂。
- **多账号快速切换（`account_switcher.py`）**：基于 Windows 凭据管理器（`advapi32.dll`）安全读取/切换账号，可选自动联动 [`agy-minibar`](https://github.com/dox0633/agy-minibar) 凭据库与配额缓存（未安装时自动静默降级，零报错）。
- **开箱自动适配**：自动发现 Clash Verge 安装位置、`verge-mihomo` 命名管道、运行时配置及 Antigravity App 安装路径；首次启动自动检测并安装缺失 Python 依赖；支持系统托盘常驻与 `agy-proxy.cmd` CLI 代理导出。

## 前置条件

| 依赖 | 说明 |
| :--- | :--- |
| **Windows 10 / 11** | 使用 Win32 命名管道、注册表发现与 Windows 凭据管理器 |
| **[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev)** | 已运行并导入你自己的代理订阅（至少含一个 `select` 策略组） |
| **[Antigravity App](https://antigravity.google/)** | 面板控制的目标桌面客户端 |
| **Python 3.10+** | 运行控制面板（`run_panel.py` 会自动安装依赖） |

## 快速开始

```bash
git clone https://github.com/dox0633/agy-proxy-panel.git
cd agy-proxy-panel
python run_panel.py
```

首次运行会自动检查并安装 `requirements.txt` 中的依赖，随后以无控制台窗口模式拉起面板。

### 首次使用流程

1. 确保 **Clash Verge Rev** 已启动并导入了自己的节点订阅。
2. 运行 `python run_panel.py` 打开面板。
3. 在节点网格中**双击选择一个可用节点**，面板会自动创建/绑定本机 `127.0.0.1:18026` 专用端口并验证出口。
4. 点击 **「启动 App」**，面板将以严格进程级隔离模式启动 Antigravity。

> 桌面快捷方式（可选）：目标设为 `pythonw.exe run_panel.py`，起始位置设为仓库目录。

## 可选环境变量

| 变量 | 说明 | 示例 |
| :--- | :--- | :--- |
| `AGS_PREFERRED_NODES` | 扫描推荐时的自定义加权节点关键词（逗号分隔） | `My-US-Node1,My-US-Node2` |
| `AGS_EXCLUSIVE_NODES` | 仅允许绑定到 Antigravity 端口的独占节点名（逗号分隔） | `My-US-Primary` |

## 文件结构

```text
├── run_panel.py                  启动器（自动依赖检查与无控制台拉起）
├── launch_antigravity_panel.py   图形化控制面板（CustomTkinter）
├── launch_antigravity.py         核心控制库（mihomo 管道 API / 端口绑定 / 进程注入）
├── node_view.py                  节点卡片网格与状态展示组件
├── ip_purity.py                  出口 IP 纯净度评估与本地知识库
├── login_guard.py                OAuth 登录链路守卫与冲突进程检测
├── account_switcher.py           多账号切换库（Windows Credential Manager）
├── proxy_panel_extras.py         本机代理引导扫描、体检修复与 CLI 代理导出
├── ide_proxy_bootstrap.js        Electron/Node fetch 进程级 CONNECT 代理桥接
├── find_pipe.ps1                 verge-mihomo 命名管道自动探测脚本
├── firewall_guard.ps1            可选 Windows 防火墙出站物理封锁脚本（管理员）
├── requirements.txt              Python 依赖清单
├── README.md                     使用说明
└── LICENSE                       MIT 许可证
```

## 常见问题

**Q: 提示「未找到 mihomo 控制管道」或「Clash 未运行」？**  
确认 Clash Verge Rev 已正常运行，或在面板右上角点「维护 → 体检修复」自动拉起并检查。

**Q: 首次打开没有绑定节点，点启动被拦截？**  
面板遵循“绝不自动猜节点/绝不回退直连”原则，请先在节点列表中**双击选中一个节点**完成 `18026` 端口绑定，再点击启动。

**Q: 节点列表默认只显示美区，想选其他地区怎么办？**  
在节点列表上方切换到「全部节点」即可选择订阅中的任意单节点。

**Q: `firewall_guard.ps1` 是必须开启的吗？**  
不是。它是可选的高隔离物理兜底工具；启用后会通过 Windows 防火墙阻断 Antigravity 直连公网（直接双击原桌面图标将无法联网，必须通过本面板启动），如需恢复直接运行 `-Remove`。

## License

[MIT](LICENSE)
