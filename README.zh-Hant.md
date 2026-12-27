# 漏洞與資料外洩防禦手冊（2026 公開版）

**語言 / Language：** [English](README.md) | **繁體中文**

**維護團隊：** 港盾網絡安全顧問（HarbourShield Cyber Advisory）— Z-ONE HK COMPANY LIMITED  
**聯絡電郵：** `cybersecurity@z-one.com.hk`  
**授權條款：** MIT（歡迎免費使用、修改與分享）  

> 本開源指南與輕量級自檢工具專為工程團隊、中小企及 IT 管理員設計，協助快速防範 **2026 年最常見的系統漏洞與資料外洩風險**。

---

## 1. 2026 漏洞與資料外洩態勢摘要

選擇防禦工具前，先掌握當前導致資料外洩的真實主因：

| 指標 | 2026 年關鍵數據 | 資料來源 |
| :--- | :--- | :--- |
| **全球平均外洩成本** | **499 萬美元**（按年升 12%）；美國高達 **1,150 萬美元** | IBM Cost of a Data Breach 2026 |
| **首號初始入侵途徑** | **漏洞利用佔 31%**，首次超越憑證竊取成為第一位 | Verizon DBIR 2026 |
| **修補落後缺口** | 僅 **26%** 的 CISA 已知被利用漏洞（KEV）獲完整修補；修復中位數延至 **43 天** | Verizon DBIR 2026 |
| **AI 攻擊與 Shadow AI** | **25%** 惡意外洩由 AI 驅動（平均 600 萬美元）；**43%** 事故涉及未受控 Shadow AI（平均 539 萬美元） | IBM 2026 |
| **人為與第三方風險** | **62%** 外洩涉及人為因素；**48%** 涉及第三方或供應鏈 | Verizon DBIR 2026 |
| **加密缺口與偵測時間** | **53%** 受害機構未落實傳輸及靜態加密；平均偵測與遏止時間 **247 天** | IBM 2026 |
| **香港本地威脅概況** | 2025 年錄得 **15,877 宗**事故（+27%）；2026 上半年釣魚佔 **63%**、殭屍網絡佔 **16%**；約 **30%** 香港企業缺乏專職安全人員 | HKCERT 2025–2026 |

### 五大常見根因（OWASP Top 10 2025/2026 與 CISA KEV）
1. **未修補的邊界設備與對外服務：** VPN、防火牆、IIS/.NET 伺服器及遠端管理工具在漏洞公開後數小時內即遭武器化利用。
2. **權限控管失效（A01）與安全組態錯誤（A02）：** 公開雲端儲存桶、過度寬鬆的 IAM 權限、未啟用 MFA 及 SSRF。
3. **軟件供應鏈失效（A03）：** 被污染的 npm/PyPI 套件、CI/CD 密鑰外洩及未經審查的第三方供應商。
4. **加密機制失效（A04）：** 資料庫未加密、API 密鑰誤提交至 Git、以及過時的 TLS 設定。
5. **釣魚攻擊與 Shadow AI 資料外洩：** 員工受 AI 釣魚／語音冒充誘騙，或將客戶個資（PII）、原始碼與合約貼上公開 AI 工具。

---

## 2. 五大簡易防禦支柱（80/20 基礎基線）

絕大多數資料外洩皆源自可預防的基礎疏漏。落實以下五大措施即可消除大部分日常風險：

### 支柱一：風險導向修補（不再盲目追趕所有 CVE）
- **優先處理 CISA KEV：** 凡列入 [CISA KEV 目錄](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) 的對外系統（防火牆、VPN、網站伺服器、SSO），嚴重漏洞須於 **72 小時**內修補，高危漏洞於 **14 天**內修補。
- **淘汰過期（EOL）硬件與系統：** 停止支援的路由器及 Windows Server 2012/2012 R2 已無安全更新，是殭屍網絡與勒索軟件的首選入口。
- **自動化依賴更新：** 在所有程式碼庫啟用 Dependabot 或 Renovate。

### 支柱二：抗釣魚身分驗證與存取控管
- **全面強制 MFA：** 管理員、雲端主控台、電郵、VPN 及財務審批應優先採用 **FIDO2 / 通行密鑰（Passkeys）**。
- **消除共用管理員帳號：** 落實最小權限原則，員工離職後 24 小時內撤銷所有存取權。
- **保護電郵網域：** 設定 **SPF、DKIM 及 DMARC（`p=quarantine` 或 `p=reject`）**，阻擋網域冒充。

### 支柱三：保護靜態、傳輸及備份資料
- **全面加密敏感資料：** 傳輸層強制 TLS 1.2/1.3；資料庫、手提電腦（FileVault/BitLocker）與雲端儲存啟用 AES-256 加密。
- **杜絕程式碼密鑰外洩：** 切勿將 `.env`、API 金鑰或私鑰提交至 Git，並啟用提交前密鑰掃描。
- **3-2-1-1-0 備份原則：** 3 份複本、2 種媒介、1 份異地、**1 份不可變／離線複本**，並確保 **0 次未經驗證的還原**（每季實測還原一次）。

### 支柱四：強化雲端組態與軟件供應鏈
- **預設封鎖公開儲存桶：** 啟用 AWS S3 Block Public Access 或 Azure/GCP 同等功能。
- **產出軟件物料清單（SBOM）：** 在 CI/CD 追蹤第三方套件與容器映像，一旦爆出新 CVE 可即時盤點影響範圍。
- **審查關鍵供應商：** 合約須要求 MFA、加密及 48–72 小時資料外洩通報條款。

### 支柱五：務實的 AI 與 Shadow AI 護欄
- **發佈一頁式《AI 可接受使用守則》：** 列明獲准使用的企業級零留存（Zero-Data-Retention）AI 工具，禁止向消費級 AI 貼上客戶個資、密碼或原始碼。
- **為 AI 代理加上人工審批：** 切勿授予自動化 AI 工具無限制的寫入、刪除或付款權限。

---

## 3. 免費與開源安全工具清單

無須龐大預算即可建立穩健基線，建議由以下開源工具起步：

| 類別 | 建議免費／開源工具 | 防範風險 |
| :--- | :--- | :--- |
| **密鑰與程式碼掃描** | `gitleaks`、`trufflehog`、`Semgrep` (OSS) | 硬編碼 API 金鑰、SQL 注入、XSS、不安全寫法 |
| **依賴與容器掃描（SCA）** | `Trivy`、`OSV-Scanner`、GitHub Dependabot | 含已知漏洞之開源套件與 Docker 映像 |
| **網站與 API 測試** | `OWASP ZAP`、`Nuclei`（僅限授權目標） | OWASP Top 10 常見漏洞與外露管理後台 |
| **雲端組態審計** | `Prowler`、`ScoutSuite` | 公開 S3 儲存桶、開放安全組、過寬 IAM 權限 |
| **端點與日誌監控** | `Wazuh` (SIEM/XDR)、`OSQuery` | 入侵偵測、檔案完整性監控、日誌留存 |
| **密碼與 MFA 管理** | `Bitwarden` / `KeePassXC`、硬件安全金鑰 | 密碼重用、憑證竊取、釣魚攻擊 |
| **快速基線自檢（內附）** | `scripts/quick_security_audit.py`（本專案） | 唯讀檢查 HTTP 安全標頭、TLS、SPF/DMARC 與本地密鑰外洩 |

---

## 4. 內附開源入門腳本：`quick_security_audit.py`

本專案內附**零外部依賴的 Python 3 腳本**（`scripts/quick_security_audit.py`），執行安全、唯讀的基礎基線檢查：

1. **網站與 TLS 檢查（`--url https://yourdomain.com`）：** 檢查 TLS 憑證有效期、協議版本、必要 HTTP 安全標頭及伺服器版本外洩。
2. **電郵防偽造檢查（`--domain yourdomain.com`）：** 查詢 DNS TXT 記錄中的 `SPF` 與 `_dmarc` 政策。
3. **本地程式碼庫掃描（`--path ./your-project`）：** 偵測常見硬編碼密鑰（AWS 金鑰、私鑰、GitHub/Slack Token）及誤留的 `.env` 檔案。

### 快速指令範例
```bash
# 檢查已授權網站之 TLS 與 HTTP 安全標頭
python3 scripts/quick_security_audit.py --url https://example.com

# 檢查電郵防偽造設定（SPF / DMARC）
python3 scripts/quick_security_audit.py --domain example.com

# 掃描本地專案資料夾是否有誤留的 .env 或硬編碼密鑰
python3 scripts/quick_security_audit.py --path ./my-project

# 執行全部檢查並匯出 JSON 報告
python3 scripts/quick_security_audit.py --url https://example.com --domain example.com --path . --json report.json
```

> **授權聲明：** 僅可對您擁有或已獲書面授權的系統執行 `--url` 及 `--domain` 檢查。

---

## 5. 30 天快速落實清單

- **第 1 週（身分與邊界）：** 為電郵、雲端及 GitHub 全面啟用 MFA；設定 SPF/DKIM/DMARC；對公開網域與主程式碼庫執行 `quick_security_audit.py`。
- **第 2 週（修補與密鑰）：** 修補對外伺服器與防火牆；輪換任何外露密鑰；在 CI 啟用 Dependabot 與 `gitleaks`。
- **第 3 週（備份與加密）：** 確認全公司電腦硬碟加密及資料庫加密；實測一次離線／不可變備份還原。
- **第 4 週（AI 與應變準備）：** 向全員發佈一頁式 AI 使用守則；備妥一頁式事故聯絡表（聯絡人、會話撤銷步驟及法規通報時限，如香港第 653 章 48 小時／PDPO／GDPR 72 小時）。

---

## 參考威脅通報
- [2026 年 12 月最新網絡威脅情報簡報（繁體中文）](threat-intelligence/Latest_Cyber_Threats_Dec_2026.zh-Hant.md)
- [Latest Cyber Threats Intelligence Briefing — Dec 2026 (English)](threat-intelligence/Latest_Cyber_Threats_Dec_2026.md)

## 需要為機構度身訂造的深度防禦方案？

本公開工具包涵蓋 80/20 基礎防護。如貴機構需要**人工滲透測試、香港第 653 章／HKMA／SFC／PDPO 合規就緒、AI／LLM 紅隊測試、雲端架構強化或專屬資料外洩應變計劃**，歡迎聯絡 **港盾網絡安全顧問（HarbourShield Cyber Advisory）**：

- **電郵：** `cybersecurity@z-one.com.hk`
- **工作語言：** 廣東話 · English · 普通話
