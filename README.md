# 🛡️ Investigation Case Files

[![MIT License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Focus](https://img.shields.io/badge/Focus-Real--World_%26_Homelab_SOC-blue)](#)
[![Role](https://img.shields.io/badge/Role-Tier--1_SOC_Analyst-059669)](#)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v16.1-red)](https://attack.mitre.org/)

Hands-on Security Operations Center (SOC) alert triage, threat hunting, and incident analysis case files. Each investigation documents real-world and lab threat scenarios end-to-end following a defensible 6-step SOC Tier-1 framework.

---

## 🧭 Investigation Methodology

Every case file follows a standardized triage workflow:

1. **Executive Summary:** Rapid 3-sentence operational brief (trigger, impact, containment).
2. **Alert Scope:** Targeted assets, attacker IPs, external ASNs, and compromised identities.
3. **Investigation Timeline:** Correlated cross-source telemetry (Brim, Wireshark, SIEM, EDR) with visual forensic evidence.
4. **Disproving the Benign Hypothesis:** Verifying change windows, vulnerability scanners, or admin scripts before declaring a true positive.
5. **Defanged IOCs:** Clean IPv4s, domains, hashes, and dropped file paths ready for CTI ingestion.
6. **Containment & Remediation:** Tactical endpoint isolation, network blocking, and Tier-2 escalation.

---

## 📋 Case Files

*Ordered by operational impact — starting with flagship multi-source SIEM/EDR intrusions (Linux & Windows), followed by deep SPL threat hunting, packet-level forensics, high-volume phishing queue triage, and static malware analysis.*

| Case # | Alert & Scenario | Focus | Verdict | Report |
| :---: | :--- | :--- | :---: | :---: |
| **01** | [CRM Portal Breach – Web Shell Upload to Database Exfiltration](cases/case-01-portal-drop/investigation.md) | Splunk / EDR / Linux | **True Positive** | [Read Case File](cases/case-01-portal-drop/investigation.md) |
| **02** | [End-to-End Enterprise Intrusion – Macro Foothold to Exfiltration](cases/case-02-macro-foothold-to-exfiltration/investigation.md) | SOC Sim / Sysmon / C2 | **True Positive** | [Read Case File](cases/case-02-macro-foothold-to-exfiltration/investigation.md) |
| **03** | [Persistence & Lateral Execution via WMIC & PowerShell](cases/case-03-investigating-with-splunk/investigation.md) | SIEM / Splunk | **True Positive** | [Read Case File](cases/case-03-investigating-with-splunk/investigation.md) |
| **04** | [ET MALWARE MirrorBlast CnC Activity M3 (TA505)](cases/case-04-warzone-1/investigation.md) | PCAP / C2 Triage | **True Positive** | [Read Case File](cases/case-04-warzone-1/investigation.md) |
| **05** | [Phishing Unfolding – DNS Exfiltration via PowerShell & nslookup](cases/case-05-phishing-unfolding/investigation.md) | SOC Sim / Splunk / Sysmon | **True Positive** | [Read Case File](cases/case-05-phishing-unfolding/investigation.md) |
| **06** | [Malicious PDF Analysis – Weaponized PDF Launch to Encoded PowerShell](cases/case-06-pdf-malware-analysis/investigation.md) | Malware Analysis / PDF | **True Positive** | [Read Case File](cases/case-06-pdf-malware-analysis/investigation.md) |

> **Note on False Positive & Benign Noise Triage:** Real SOC queues are dominated by benign noise. Inside these multi-alert scenarios, see **Case 01 – Alert 4** (verifying hands-on-keyboard root maintenance on `TMPEU-UATSERVER` as isolated/benign), **Case 02 – Evidence 6** (verifying and closing Alert 6352 on Microsoft Office's signed `ai.exe` helper as a False Positive without host escalation), and **Case 05** (triaging 35 unexecuted spam/phishing alerts vs. 1 real endpoint intrusion).

---

## 👤 Author

* **Mahi Al Jaber** ([@mahialjaber](https://github.com/mahialjaber))  
* Security Analyst / Detection Engineer | [X (@mahialjaver)](https://x.com/mahialjaver)
