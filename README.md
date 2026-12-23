# Santiago Rodríguez | Blue Team Portfolio

![Blue Team portfolio banner with a stylized timeline of sign-in events](docs/portfolio/blue-team-banner.svg)

IT support specialist and Systems Engineering student in Colombia, building toward a first **SOC L1 / Junior Cybersecurity Analyst** role. I bring experience prioritizing support tickets, documenting support cases, and escalating incidents with Jira and Remedy. The labs below show how I apply that workflow to defensive security using synthetic data.

**Start here:** Open the [Windows Authentication Investigation](https://github.com/THERY14/windows-auth-investigation), compare your timeline with the walkthrough, then try the [SOC Alert Triage Lab](https://github.com/THERY14/soc-alert-triage-lab) to practice documenting and escalating alerts.

![Defensive triage workflow: review events, validate context, then document and escalate as warranted](docs/portfolio/triage-workflow.svg)

## Featured projects

| Project | What you can review | Skills demonstrated |
|---|---|---|
| [Windows Authentication Investigation](https://github.com/THERY14/windows-auth-investigation) | A synthetic Windows sign-in timeline, CSV evidence and a walkthrough. | Event IDs 4624 and 4625, timeline reconstruction, evidence notes |
| [SOC Alert Triage Lab](https://github.com/THERY14/soc-alert-triage-lab) | A synthetic alert queue, a decision template and a reference resolution. | Alert prioritization, validation, escalation |
| [DNS Triage Lab](projects/dns-triage-lab/) | Python CLI to review synthetic DNS events and flag NXDOMAIN bursts and long labels. | DNS, network security, alert validation, JSON reports |
| [SOC Log Analyzer](projects/soc-log-analyzer/) | A Python tool that flags repeated sign-in failures and successful sign-ins after failure bursts. | Python, log parsing, JSON output, unit tests |
| [Linux Posture Audit](projects/linux-posture-audit/) | A read-only baseline checker that documents findings and when a check cannot be verified. | Linux, SSH configuration, permissions, risk prioritization |
| [CyberLabKit](#cyberlabkit) | A local CLI for creating lab workspaces and generating Markdown evidence reports. | Python CLI, reproducible lab documentation |

## Project 1 — SOC Log Analyzer

A small defensive triage utility for JSONL, JSON, and CSV authentication events.

- Groups failed logins by source IP and username.
- Flags repeated failures and a successful login after a failure burst.
- Assigns severity and exports machine-readable JSON.
- Includes synthetic sample events and unit tests.

**Run it**
```bash
cd projects/soc-log-analyzer
python soc_log_analyzer.py sample_auth.jsonl
python -m unittest -v
```

[Open project documentation →](projects/soc-log-analyzer/README.md)

## Project 2 — Linux Posture Audit

A read-only Linux baseline checker. It reviews selected SSH settings, UFW status, IPv4 forwarding, shadow-file permissions, and default UMASK.

- Produces findings with severity, status, evidence, and remediation guidance.
- Reports UNKNOWN when a check cannot be completed.
- Does not change system configuration.
- Includes tests and a JSON output option.

**Run it**
```bash
cd projects/linux-posture-audit
python linux_posture_audit.py
python -m unittest -v
```

[Open project documentation →](projects/linux-posture-audit/README.md)

## CyberLabKit

CyberLabKit is an offline-first toolkit for creating and documenting safe cybersecurity learning labs.

Current commands:
- `cyberlabkit check` — checks local learning prerequisites.
- `cyberlabkit init <name>` — creates a lab workspace with notes and evidence folders.
- `cyberlabkit report <name>` — generates a Markdown lab report.

**Quick start**
```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
# .venv\\Scripts\\Activate.ps1
pip install -e .
cyberlabkit check
cyberlabkit init my-first-lab
cyberlabkit report my-first-lab
```

## Technical focus

- **Security operations:** authentication-log review, alert triage, incident documentation.
- **Systems:** Windows and Linux support, Linux security baselines, troubleshooting.
- **Automation:** Python fundamentals, command-line tools, structured JSON reporting.
- **IT operations:** ticket handling, prioritization, documentation, and SLA awareness.
- **Learning path:** SOC fundamentals, SIEM concepts, network security, vulnerability management, and incident response.

## Certifications & learning

- Cisco Networking Academy — Introduction to Cybersecurity
- Cisco Networking Academy — Python Essentials 1
- Cisco Networking Academy — Networking Basics (completed December 2026)
- Santander Academy — Introduction to Data Science

## Engineering quality

- Python 3.10+
- Standard-library-first implementations where practical
- Automated tests with GitHub Actions
- Synthetic sample data; no customer or private production logs
- Clear scope, limitations, and remediation guidance

## Roadmap

- [x] Build a repeatable cybersecurity lab workspace (CyberLabKit MVP)
- [x] Create an authentication-log triage prototype
- [x] Create a read-only Linux posture baseline prototype
- [ ] Add time-window correlation and Windows Event Log parsing
- [ ] Add more Linux checks with distribution-aware validation
- [ ] Publish investigation write-ups with sanitized evidence
- [ ] Add SIEM integration labs (e.g. Wazuh) in an isolated environment

## About this portfolio

I am pursuing opportunities in **SOC L1 / Junior Cybersecurity Analyst / Blue Team** roles. My approach is to connect my IT support and systems foundation with practical security automation and documented hands-on work.

**Languages:** Spanish (native); English — developing professional proficiency.

## Responsible use

These projects are for education and defensive security. Use only synthetic data or systems you own or have explicit authorization to assess. Findings are indicators for human review, not proof of compromise or compliance.

---
*Maintained by [@THERY14](https://github.com/THERY14).*
