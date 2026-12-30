# BugLock｜漏洞回報去重與狀態鎖定系統

Web3 期末專案：漏洞回報去重與狀態鎖定系統（Base Sepolia 測試網）。

- 前端看板：`index.html`（公開網址 https://413631622-tku.github.io/buglock/ ）
- 一鍵部署頁：`deploy.html`
- 智慧合約：`BugReportRegistry.sol`（Solidity ^0.8.24）
- Base Sepolia 合約地址：0x4857631c6A264574C33503eec29Dd2c70FaeEdc1

核心循環：提交報告雜湊 → 擋下重複登記 → 維護者標記已確認（Triaged）→ 已修補（Fixed）→ 狀態鎖定。
鏈上只存報告雜湊、回報者地址、狀態與時間戳；漏洞細節（PoC）留在鏈下，避免修補前公開。
