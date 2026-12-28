# 決策紀錄

## 2026-12-09：CodeQL 告警 #1–#5 駁回

- **#1、#3、#4、#5（`tests/test_audit_oauth_credentials.py`，`used in tests`）**：測試輔助函式在暫存目錄寫假憑證、並刻意把 fixture 檔 chmod 成 0o644／0o755，目的就是讓稽核工具抓到權限過寬；不含真實機密、不隨產品發佈。
- **#2（`tools/screen_privacy.py:560`，`false positive`）**：該行 `print(redact_text(text))` 只在 `inspect_ocr_text` 判定沒有機密（`sensitive == False`）時才輸出，而且輸出的就是遮罩後的文字，這是工具的功能。命中機密的分支只印標籤（`scan_secrets`／`drop_image_pii_hits` 回傳的是標籤，不是原文）。CodeQL 是依變數名稱 `secret` 推定污染。
- **重新評估條件**：`screen_privacy.py` 的輸出分支改動、或 `scan_secrets` 回傳值開始含原文時，這條判斷要重做。

## 2026-12-26：測試只在 Windows 跑

本 repo 只維護 Windows（維護者 2026-12-22 的決定）。單元測試不再跑 Ubuntu，Windows 那份跑的是同一組測試。

## 2026-12-29：改壞測試（mutation）改成可重跑的清單

- 鐵律 3 原本靠每次手動改壞再跑測試，沒有留下紀錄，日後改測試時漏掉也不會知道。現在把關鍵判斷寫進 `scripts/mutations.json`，CI 每次重跑。
- 第一次執行就找到三處沒有測試保護的判斷：OCR 敏感關鍵字的門檻值、`write_tools` 拿掉內建寫入工具時仍須附收據、`audit_oauth_credentials --strict` 只有警告時要回 1。三處的程式本來就是對的，補的是測試。
- 觀念來自 [Hao0321/claude-skill-code-cleanup](https://github.com/Hao0321/claude-skill-code-cleanup)（MIT，作者 Hao0321）的 `mutation_check`：`old` 必須剛好出現一次，否則視為清單過期。感謝作者。本 repo 的程式自行撰寫，沒有複製程式碼，也沒有安裝該套件；另外加上「改完語法錯誤不算抓到」「未改動時測試就紅則判無法判斷」。
- 只收關鍵判斷，不追求全面覆蓋；抓到只代表那一處有測試保護，不代表工具沒有漏洞。

## 2026-12-29：補救 Windows 內建 OCR 的兩種讀錯

- 做螢幕錄影掃描時，用合成畫面實測 Windows 內建 OCR：假 AWS 金鑰的 `AKIA` 讀成 `AKlA`，中文字之間全被插入空白。舊版對這兩種文字都判 `pass`，截圖會照樣送出。
- 只加嚴丟圖判斷（`ocr_slip_hits`），不改遮蔽輸出。形近字互換只套用有固定前綴的金鑰；`0`／`O` 不處理，因為金鑰本文本來就接受兩者。
- 其他讀錯（底線變連字號、字元遺漏）仍會漏，README 能力邊界已註明。
