#!/usr/bin/env python3
"""把檢查工具故意改壞，確認測試真的會紅（AGENTS.md 鐵律 3 的自動化）。

每一筆改壞寫在 scripts/mutations.json：file、old、new、tests、why。
做法：把 repo 複製到暫存目錄，改一處，只跑指定的測試檔，測試紅了才算抓到。原始碼不會被動到。

觀念來自 Hao0321/claude-skill-code-cleanup（MIT）的 mutation_check；本檔自行撰寫，沒有複製程式碼。

結束碼：0 每一筆都被測試抓到；1 有改壞沒被抓到，或清單過期（old 沒有剛好出現一次、改完語法錯誤）；
2 無法判斷（未改動時測試就沒過、逾時、清單讀不到或是空的）。
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIELDS = ("file", "old", "new", "tests", "why")
SKIP = shutil.ignore_patterns(".git", "__pycache__", ".venv", "*.pyc")
KILLED, SURVIVED, BROKEN, UNKNOWN = "KILLED", "SURVIVED", "BROKEN", "NOT_CHECKED"


def load(path: Path) -> list[dict]:
    """讀清單；格式不對就丟 ValueError，不得默默少跑幾筆。"""
    items = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(items, list) or not items:
        raise ValueError("清單必須是非空陣列")
    for i, item in enumerate(items, 1):
        if not isinstance(item, dict) or set(item) != set(FIELDS) or not all(
            isinstance(item[k], str) and item[k] for k in FIELDS if k != "new"
        ) or not isinstance(item["new"], str) or item["old"] == item["new"]:
            raise ValueError(f"第 {i} 筆欄位不對，需要 {'、'.join(FIELDS)}，且 old 與 new 不同")
    return items


def mutate(source: str, item: dict) -> str:
    """回傳改壞後的原始碼；對不上就丟 ValueError。"""
    count = source.count(item["old"])
    if count != 1:
        raise ValueError(f"old 出現 {count} 次，必須剛好 1 次")
    mutated = source.replace(item["old"], item["new"])
    try:
        compile(mutated, item["file"], "exec")
    except SyntaxError as exc:
        raise ValueError(f"改完語法錯誤（第 {exc.lineno} 行），測試會因此變紅，不算抓到") from exc
    return mutated


def run_tests(root: Path, tests: str, timeout: float) -> int | None:
    """跑一個測試檔，回結束碼；逾時回 None。一個測試都沒跑到固定回 5（Python 3.11 會回 0）。"""
    try:
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "unittest", "discover", "-f", "-s", "tests", "-p", tests],
            cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        return None
    return 5 if b"\nRan 0 tests in " in proc.stderr.replace(b"\r\n", b"\n") else proc.returncode


def check(item: dict, root: Path, timeout: float) -> tuple[str, str]:
    """item 為一筆改壞；回（結果, 說明）。"""
    with tempfile.TemporaryDirectory(prefix="mutation-") as tmp:
        copy = Path(tmp) / "repo"
        shutil.copytree(root, copy, ignore=SKIP)
        target = (copy / item["file"]).resolve()
        if copy.resolve() not in target.parents or not target.is_file():
            return BROKEN, "找不到檔案"
        try:
            target.write_text(mutate(target.read_text(encoding="utf-8"), item), encoding="utf-8", newline="\n")
        except ValueError as exc:
            return BROKEN, str(exc)
        code = run_tests(copy, item["tests"], timeout)
    if code is None:
        return UNKNOWN, f"超過 {timeout:g} 秒"
    # unittest：1 是有測試失敗；5 是一個測試都沒跑到；其他是沒能正常執行
    if code == 1:
        return KILLED, ""
    return (SURVIVED, "測試照樣通過") if code == 0 else (UNKNOWN, f"測試沒有正常執行（結束碼 {code}）")


def baseline(items: list[dict], root: Path, timeout: float, jobs: int) -> list[str]:
    """沒改之前測試就紅的話，後面的「抓到」都沒有意義。"""
    names = sorted({i["tests"] for i in items})
    with ThreadPoolExecutor(jobs) as pool:
        codes = list(pool.map(lambda n: run_tests(root, n, timeout), names))
    return [n for n, c in zip(names, codes) if c != 0]


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="把檢查工具故意改壞，確認測試會紅。結束碼：0 都抓到、1 有漏、2 無法判斷。")
    parser.add_argument("--list", type=Path, default=ROOT / "scripts" / "mutations.json", help="改壞清單")
    parser.add_argument("--root", type=Path, default=ROOT, help="要檢查的 repo")
    parser.add_argument("--jobs", type=int, default=3, help="同時跑幾筆（預設 3）")
    parser.add_argument("--timeout", type=float, default=90, help="每次測試的秒數上限（預設 90）")
    args = parser.parse_args(argv)
    try:
        items = load(args.list)
    except (OSError, ValueError) as exc:
        print(f"[ERROR] 清單無法使用：{exc}")
        return 2
    jobs = max(1, args.jobs)
    red = baseline(items, args.root, args.timeout, jobs)
    if red:
        print(f"[NOT_CHECKED] 還沒改就沒通過：{'、'.join(red)}")
        return 2
    with ThreadPoolExecutor(jobs) as pool:
        results = list(pool.map(lambda i: check(i, args.root, args.timeout), items))
    for item, (state, note) in zip(items, results):
        print(f"[{state}] {item['file']}：{item['why']}{'（' + note + '）' if note else ''}")
    states = [s for s, _ in results]
    print(f"共 {len(states)} 筆，抓到 {states.count(KILLED)}、漏掉 {states.count(SURVIVED)}、"
          f"清單過期 {states.count(BROKEN)}、無法判斷 {states.count(UNKNOWN)}")
    if SURVIVED in states or BROKEN in states:
        return 1
    return 2 if UNKNOWN in states else 0


if __name__ == "__main__":
    sys.exit(main())
