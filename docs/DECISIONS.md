# 決策紀錄

## 2026-12-09：CodeQL 告警 #1–#5 駁回

- **#1、#3、#4、#5（`tests/test_audit_oauth_credentials.py`，`used in tests`）**：測試輔助函式在暫存目錄寫假憑證、並刻意把 fixture 檔 chmod 成 0o644／0o755，目的就是讓稽核工具抓到權限過寬；不含真實機密、不隨產品發佈。
- **#2（`tools/screen_privacy.py:560`，`false positive`）**：該行 `print(redact_text(text))` 只在 `inspect_ocr_text` 判定沒有機密（`sensitive == False`）時才輸出，而且輸出的就是遮罩後的文字，這是工具的功能。命中機密的分支只印標籤（`scan_secrets`／`drop_image_pii_hits` 回傳的是標籤，不是原文）。CodeQL 是依變數名稱 `secret` 推定污染。
- **重新評估條件**：`screen_privacy.py` 的輸出分支改動、或 `scan_secrets` 回傳值開始含原文時，這條判斷要重做。

## 2026-12-26：測試只在 Windows 跑

本 repo 只維護 Windows（維護者 2026-12-22 的決定）。單元測試不再跑 Ubuntu，Windows 那份跑的是同一組測試。
