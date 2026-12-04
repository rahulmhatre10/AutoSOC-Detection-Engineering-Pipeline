# AutoSOC: End-to-End Detection Engineering & AI Triage Pipeline

An automated, self-hosted SOC detection engineering and incident triage pipeline integrating **Kali Linux** attack simulations, **Windows 10** telemetry (Sysmon + PowerShell Script Block Logging), **Hayabusa** with custom **Sigma rules**, **VirusTotal** threat intelligence enrichment, and local **Ollama (`llama3.2:3b`)** LLM triage.

## System Architecture

```mermaid
flowchart LR
    A[Kali Linux<br/>Attack Simulation] -->|Host-Only VMnet1| B[Windows 10<br/>Sysmon + PS Logging]
    B -->|Export .evtx| C[Hayabusa + Custom<br/>Sigma Rules V1/V2]
    C -->|alerts.jsonl| D[Python Mini-SOAR<br/>VirusTotal Enrichment]
    D -->|JSON Context| E[Local Ollama<br/>Llama 3.2 3B Triage]
    E --> F[Dual-Audience Report<br/>+ Human Audit]
```

## MITRE ATT&CK Coverage Heatmap
Simulated and detected 5 adversarial techniques across Execution, Persistence, Privilege Escalation, Credential Access, and Command & Control (`T1059.001`, `T1105`, `T1547.001`, `T1053.005`, `T1110.003`):

![MITRE ATT&CK Coverage Heatmap](mitre_heatmap.png)

## Detection Engineering: Sigma Rule V1 vs. V2 Evasion Hardening
* **Rule V1 (`certutil_v1.yml`):** Baseline rule matching exact process path (`\certutil.exe`) and hyphenated `-urlcache` flag. Vulnerable to binary renaming and slash/flag variations (`/urlcache`, `-verifyctl`).
* **Rule V2 (`certutil_v2.yml`):** Hardened rule inspecting PE header metadata (`OriginalFileName: 'CertUtil.exe'`) and flag substrings (`urlcache`, `verifyctl`, `split`) to catch renamed binaries and command-line obfuscation.

## Automated AI Triage Output
![AutoSOC Terminal Output](triage_demo.png)

### AI Hallucination & Human-in-the-Loop (HITL) Audit
Running a lightweight local model (`llama3.2:3b`) reduced initial triage time from ~15 minutes to under 20 seconds, but manual verification revealed MITRE ATT&CK mapping hallucinations:

| AI Output (`llama3.2:3b`) | Actual MITRE ATT&CK Ground Truth | Analyst Verdict |
| :--- | :--- | :--- |
| `T1210: Command and File Injection` | `T1210` is *Exploitation of Remote Services* | Hallucinated — Corrected manually |
| `T1070: User Execution` | `T1070` is *Indicator Removal* | Hallucinated — Corrected manually |
| `T1059: Impersonation` | `T1059` is *Command & Scripting Interpreter* | Hallucinated — Corrected manually |

**Takeaway:** Small local LLMs are effective for rapid summarization, but deterministic Sigma rules and human Tier-2 validation remain essential for accurate MITRE mapping and containment.
