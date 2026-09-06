"""执行 SakuraFRP 自动签到，并按结果推送 Server酱 通知。

作为定时任务入口替代直接运行 auto_signin_http.py：
1. 以子进程运行 auto_signin_http.py，输出照常追加到 signin.log
2. 根据退出码与输出标记判定签到成功/失败
3. 读取 .env 中的 SERVERCHAN_SENDKEY，推送 Server酱（成功/失败均推送）
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import httpx
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "signin.log"
MAIN_SCRIPT = BASE_DIR / "auto_signin_http.py"

# 日志尾部追加到通知里的行数
LOG_TAIL_LINES = 30


def serverchan_push(sendkey: str, title: str, desp: str) -> bool:
    """通过 Server酱 推送消息，返回是否推送成功。

    兼容新旧两种 Key 格式：
    - sctp<数字>t... -> https://<数字>.push.ft07.com/send/<key>.send
    - 其他（SCT...） -> https://sctapi.ftqq.com/<key>.send
    """
    match = re.match(r"sctp(\d+)t", sendkey)
    if match:
        url = f"https://{match.group(1)}.push.ft07.com/send/{sendkey}.send"
    else:
        url = f"https://sctapi.ftqq.com/{sendkey}.send"

    try:
        resp = httpx.post(
            url,
            data={"text": title, "desp": desp.replace("\n", "\n\n")},
            timeout=15,
        )
        data = resp.json()
        if data.get("errno") == 0 or data.get("code") == 0:
            return True
        print(f"Server酱 推送失败！响应: {data.get('message', data)}")
    except Exception as e:
        print(f"Server酱 推送异常: {e}")
    return False


def main() -> int:
    """运行签到脚本并推送结果通知，返回签到脚本的退出码。"""
    load_dotenv(BASE_DIR / ".env")
    sendkey = os.getenv("SERVERCHAN_SENDKEY", "").strip()

    start = time.time()
    proc = subprocess.run(
        [sys.executable, str(MAIN_SCRIPT)],
        cwd=BASE_DIR,
        capture_output=True,
        text=True,
    )
    output = (proc.stdout or "") + (proc.stderr or "")

    # 输出照常落盘，保持原有 signin.log 行为
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(output)

    # 主脚本签到失败时退出码仍为 0，需结合输出标记判定
    success = proc.returncode == 0 and "✓ 签到成功" in output
    elapsed = time.time() - start

    title = "SakuraFRP 自动签到成功" if success else "SakuraFRP 自动签到失败"
    tail = "\n".join(output.splitlines()[-LOG_TAIL_LINES:])
    desp = (
        f"- 时间: {datetime.now():%Y-%m-%d %H:%M:%S}"
        f"\n- 结果: {'成功' if success else '失败'}"
        f"（耗时 {elapsed:.1f}s，退出码 {proc.returncode}）"
        f"\n\n**日志末尾**:\n\n```text\n{tail}\n```"
    )

    if not sendkey:
        print("未配置 SERVERCHAN_SENDKEY，跳过 Server酱 推送")
    elif serverchan_push(sendkey, title, desp):
        print(f"Server酱 推送成功: {title}")
    else:
        print(f"Server酱 推送失败: {title}")

    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
