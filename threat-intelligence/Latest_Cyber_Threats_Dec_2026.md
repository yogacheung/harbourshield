# Latest Cyber Threats Intelligence Briefing — December 2026

**Language / 語言：** **English** | [繁體中文](Latest_Cyber_Threats_Dec_2026.zh-Hant.md)

**Prepared by:** 港盾網絡安全顧問 · HarbourShield Cyber Advisory (Z-ONE HK COMPANY LIMITED)  
**Contact Email:** `cybersecurity@z-one.com.hk`  
**Edition:** December 2026  
**Use Case:** Prospect briefings, LinkedIn/newsletter thought leadership, executive board decks, and tabletop drill scenarios.

---

## 1. Hong Kong Threat Landscape Snapshot (HKCERT 2025–Q3 2026)

- **Record Annual Volume (2025):** Hong Kong recorded **15,877 security incidents** in 2025—a **27% increase** from 12,536 in 2024 (per HKCERT / SFC 2 June 2026 circular).
- **H1 2026 Breakdown (8,358 total incidents vs. 8,142 in H1 2025):**
  - **Phishing:** 5,305 cases (**63%**) — dominating threat vector, heavily targeting instant-messaging accounts, e-commerce, payment portals, and cryptocurrency services.
  - **Botnets:** 1,377 cases (**16%**) — persistent latent threat, increasingly abusing end-of-life network-edge appliances.
  - **Others:** 921 cases (**11%**).
  - **Malware:** 713 cases (**9%**).
- **Notable Local Case Pattern (Q3 2026):** Following an e-commerce data breach, fraudsters launched customer-service impersonation calls/messages (using fake parcel-loss, refund, or deposit pretexts). Within one week, Hong Kong Police received **6 related cases totaling over HK$300,000 in losses**.
- **Enterprise Readiness Gap:** Nearly **30% of Hong Kong enterprises** lack dedicated cybersecurity personnel (HKCERT *Hong Kong Cybersecurity Outlook 2026*).

---

## 2. Major Global Cyber Threats & Incidents (November–December 2026)

| Threat / Incident | Date | Impact & Technique | Immediate Defender Action |
| :--- | :--- | :--- | :--- |
| **NemesIIS Exploit Chain** (`CVE-2026-142748` .NET Framework & `CVE-2026-145705` Windows) | Dec 8–17, 2026 | Active, AI-fueled exploitation targeting internet-facing Microsoft IIS / ASP.NET servers, including a reported breach of a U.S. DOJ emergency alert system. Windows Server 2012 / 2012 R2 have **no official update**. | Apply Dec 2026 patches & reboot; upgrade/isolate Server 2012/2012 R2; **rotate ASP.NET machine keys** (`web.config`, `machine.config`, `AutoGenKeys`), API keys, certs, and cloud managed-identity credentials. |
| **AI-Assisted Zero-Day Exploitation (Apereo SSO & DoorDash)** | Dec 4–8, 2026 | Attackers exploited a zero-day in **Apereo single sign-on** in an AI-assisted blitz; **DoorDash** uncovered an attack using automated AI tools; suspected AI-assisted attacks also targeted South Korean financial institutions (Q3 2026). | Enforce phishing-resistant MFA on SSO/IdP; monitor for abnormal automated request velocity; tighten conditional access and API rate limits. |
| **Ransomware Shake-Up & Extortion Campaigns** | Dec 7–15, 2026 | Global law-enforcement crackdown disrupted **Akira ransomware group** (Dec 14). Meanwhile, **Munich Re** recovered from a disruptive global attack (Dec 9), **Principal Financial** worked on 401(k) restoration (Dec 15), and **Roche** investigated a suspected attack claimed by a ShinyHunters-linked group (Dec 7). | Do not assume disruptions reduce risk—affiliates migrate rapidly. Maintain immutable offline backups, segment identity infrastructure, and run ransomware tabletop drills. |
| **Critical Infrastructure & OT Targeting** | Dec 4, 2026 | Iran-linked threat actors renewed targeting of **water and energy utility systems**. | Isolate OT/SCADA networks from corporate IT, enforce jump-host MFA, remove internet-exposed HMIs/PLCs, and monitor legacy edge appliances. |
| **Agentic AI & Corporate AI Governance Gaps** | Ongoing 2026 | HKCERT flags **agentic AI systems** (autonomous execution) and employee leaks of sensitive customer/contract data into public AI platforms as top 2026 enterprise risks. | Restrict unapproved AI tools via DLP/proxy, require human-in-the-loop approval for agentic tool execution, and adopt formal AI Acceptable Use Policies. |
| **Supply-Chain & Shared-Vendor Concentration** | Ongoing 2026 | Highlighted by both HKCERT Outlook 2026 and Hong Kong regulators' **July 2026 joint Cyber Mapping exercise** examining systemic failure from shared suppliers. | Maintain software bills of materials (SBOMs), inventory third-party dependencies, and add AI-threat & breach-notification clauses to vendor contracts. |

---

## 3. Practical Top-10 Priority Controls for Clients (Q4 2026 / Q1 2027)

1. **Emergency IIS / Windows Patch & Key Rotation** — Verify no internet-exposed server runs unpatched `CVE-2026-142748` / `CVE-2026-145705` or EOL Windows Server 2012/2012 R2.
2. **Phishing-Resistant MFA Everywhere** — Hardware keys / passkeys for admins, SSO, cloud consoles, VPNs, and finance/payment approvals.
3. **End-of-Life Edge Appliance Sweep** — Inventory and retire or firewall unsupported routers, firewalls, and VPN concentrators targeted by botnets.
4. **AI Acceptable Use & DLP Policy** — Define approved enterprise AI tools and prohibit pasting PII, credentials, source code, or client contracts into public LLMs.
5. **Agentic AI Guardrails** — Apply least-privilege API scopes and human confirmation gates for automated AI workflows.
6. **Third-Party & SBOM Inventory** — Map critical suppliers and automated dependency checks (SCA/SAST) in CI/CD pipelines.
7. **Centralized Log Retention & Monitoring** — Preserve IIS, IdP, cloud audit, and endpoint telemetry to detect intrusions and satisfy regulatory investigations.
8. **Immutable Backups & Restoration Drills** — Test bare-metal and cloud recovery against realistic extortion scenarios.
9. **Regulatory Incident-Clock Playbooks** — Practice escalating incidents within Hong Kong's **48-hour non-serious incident clock** (Cap. 653) and sector-specific HKMA/SFC/PDPO expectations.
10. **Staff Anti-Impersonation Training** — Teach employees and customers never to approve unexpected MFA prompts, install remote-control tools, or share OTPs with unsolicited callers.

---

## 4. Sources Referenced
- HKCERT *Hong Kong Cybersecurity Outlook 2026* (Jan 2026)
- HKCERT *Mid-Year Review: Security Incident Statistics H1 2026* (Aug 2026)
- HKCERT *Hong Kong Cybersecurity Incident Overview Q3 2026* (Nov 2026)
- Cybersecurity Dive — NemesIIS / DOJ / Akira / Munich Re / Apereo / Roche / DoorDash / Utility alerts (Dec 4–17, 2026)
- Acronis Threat Research Unit — *NemesIIS, 48 hours in* (Dec 10, 2026)
- Hong Kong SFC Circular 26EC32 (June 2, 2026) & Office of the Commissioner of Critical Infrastructure Code of Practice (Jan 1, 2026)
