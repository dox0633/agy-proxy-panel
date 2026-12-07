# -*- coding: utf-8 -*-
"""启动器 —— 负责依赖自检与引导面板
双击 run_panel.bat / python run_panel.py
逻辑: 检查 customtkinter/pystray/Pillow 缺失则自动 pip 安装（国内镜像优先）, 然后拉起面板
"""
import importlib.util
import subprocess
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
REQUIRED = {
    "customtkinter": "customtkinter>=5.2.2",
    "pystray": "pystray>=0.19.5",
    "PIL": "Pillow>=10.0.0",
    "yaml": "pyyaml>=6.0.1",
    "requests": "requests>=2.31.0",
    "psutil": "psutil>=5.9.0",
}


def missing():
    out = []
    for mod, pkg in REQUIRED.items():
        if importlib.util.find_spec(mod) is None:
            out.append(pkg)
    return out


def ensure_deps():
    miss = missing()
    if not miss:
        return True
    print("[setup] 缺少依赖, 自动安装:", ", ".join(miss))
    mirrors = [
        ["-i", "https://pypi.tuna.tsinghua.edu.cn/simple"],
        ["-i", "https://mirrors.aliyun.com/pypi/simple/"],
        [],
    ]
    for extra in mirrors:
        cmd = [sys.executable, "-m", "pip", "install", "--quiet", *miss, *extra]
        print("[setup] pip install", " ".join(extra) or "(pypi)")
        try:
            r = subprocess.run(cmd, timeout=300)
            if r.returncode == 0 and not missing():
                print("[setup] 依赖安装完成")
                return True
        except Exception as e:
            print("[setup] 安装失败:", e)
    print("[setup] 依赖安装失败, 请手动执行: pip install -r requirements.txt")
    return False


def main():
    if not ensure_deps():
        input("按回车退出...")
        sys.exit(1)
    panel = os.path.join(HERE, "launch_antigravity_panel.py")
    if os.name == "nt":
        # pythonw 无控制台运行
        pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        exe = pythonw if os.path.exists(pythonw) else sys.executable
        os.environ["PYTHONIOENCODING"] = "utf-8"
        subprocess.Popen([exe, panel], cwd=HERE,
                         creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0)
    else:
        subprocess.Popen([sys.executable, panel], cwd=HERE)


if __name__ == "__main__":
    main()
