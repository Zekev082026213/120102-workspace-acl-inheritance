#!/usr/bin/env python3
"""统一入口：运行全部 Python 单元测试与端到端双站演练。"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    print("== 单元测试 ==")
    rc = subprocess.call([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=ROOT)
    if rc != 0:
        return rc
    print("\n== 端到端双站演练 ==")
    rc = subprocess.call([sys.executable, "-m", "service.demo", "--clean"], cwd=ROOT)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
