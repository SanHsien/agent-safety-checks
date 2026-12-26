# AI Bot 憑證、審批疲勞與純文字假防線反模式對照（2026-12）

本文件整理 2026-12 實務案例中反覆出現之五類 Agent 安全反模式，對照本庫（`agent-safety-checks`）與姊妹專案（`harness-guard`、`SkillSpector`）的現行機械覆蓋率與待補缺口。

---

## 1. 五大安全反模式與機械防線對照表

| 反模式 | 典型錯誤做法 | 實質風險 | 現行機械防線覆蓋 | 補強建議 |
| --- | --- | --- | --- | --- |
| **1. AI Bot 直連密碼庫繞過明文限制** | 幫 Bot 另開 Bitwarden／1Password 帳號，透過呼叫密碼庫避開 LLM 拒打明文密碼的護欄 | 單次 Prompt Injection 即可外洩整個 Bot 密碼庫與所有 Passkey；移除 Passkey 亦不會立刻吊銷既有 session cookie | `screen_privacy.py` 已將密碼管理器列為 `BLOCKED_APPS` 與 `TITLE_PASSWORD_MANAGER`；`audit_oauth_credentials.py` 稽核本機憑證權限 | 維持零明文／受控環境變數注入原則，高風險登入一律由人類於隔離瀏覽器完成後僅交出短效最小權限 token |
| **2. `git-crypt` 公開庫存放敏感檔誤區** | 以為 `git-crypt` 加密內容即可安全推入公開倉庫 | `AGWA/git-crypt` 採決定性加密（相同明文產相同密文），且**不加密檔名、路徑、commit 訊息、symlink 與 gitlink**，亦不支援撤銷存取權 | `verify_agent_skill_pack_safety.py` 與 `verify_cloud_persistence_audit.py` 覆蓋明文憑證與外送風險 | 敏感資料不得進公開倉庫；備份檔案清單與檔名本身即屬中繼資料風險 |
| **3. 審批疲勞與 AI 自動代點核可（AI-in-the-loop）** | 用另一個 AI 代理替主代理自動點按上百次權限確認鈕 | 等效於實質關閉審批邊界，將「人工把關」降級為高延遲的自動放行 | `verify_tool_call_firewall.py` 驗證審批收據；`harness-guard` 攔截高危指令 | 高頻可逆操作改以明確白名單範圍一次授權，不可逆操作維持單次人工確認，禁止用模型代點授權 |
| **4. 純文字安全規則無硬隔離執法** | 只在 `SKILL.md`／系統提示詞寫「請先問再做」「不要寫檔」 | 遇長對話稀釋、模型對齊退步或外部提示注入時，純文字規則隨時可能被略過 | `harness-guard` 五支可執行 Hook＋唯讀工具白名單隔離 | 不可逆邊界一律轉成機械 Hook 或唯讀子代理工具集合，純文字僅作為輔助說明 |
| **5. 第三方 Skill 未掃即裝（ToxicSkills 風險）** | 直接執行社群 `curl\|bash`、`iwr\|iex` 或 `npx skills add` 安裝未審技能包 | 供應鏈後門、偷讀 `.env`／SSH 金鑰、隱藏指令或二進位模型未檢 | `verify_agent_skill_pack_safety.py --pack`＋`SkillSpector` 雙重靜態掃描 | 維持裝前必掃且 `REVIEW`／`UNSCANNED` 必經人工複核之硬閘門；不以 `EXIT=0` 單獨宣稱絕對安全 |

---

## 2. 本輪實測同步修補項

- **台灣國際格式手機號碼脫敏補齊（`tools/screen_privacy.py`）**：合成假資料測試顯示原規則僅匹配 `09xx-xxx-xxx`，對 `+886-912-345-678`／`+886 0912 345 678` 會漏遮；已同步於 `PII_RULES` 補齊 `(?:\+886[- ]?0?|0)9\d{2}[- ]?\d{3}[- ]?\d{3}` 並新增單元測試覆蓋。
- **不放寬任何既有防線**：本次僅新增反模式對照文件與收緊 PII 正則，未更動任何 `BLOCKED_APPS`、審批防火牆或既有安全邊界。
