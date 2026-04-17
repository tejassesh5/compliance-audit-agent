# compliance-audit-agent

AI-powered compliance auditing agent. Scans infrastructure configs and IaC files against security frameworks (CIS Benchmarks, NIST CSF, ISO 27001) and generates structured audit reports.

## Features (planned)
- Scan Terraform / YAML / JSON configs for compliance violations
- Map findings to CIS / NIST / ISO control IDs
- AI-assisted risk scoring via Gemini
- Export reports as Markdown, JSON, or CSV

## Stack
- Python 3.11+
- Google Gemini API
- Typer CLI
- Rich (terminal output)
- PyYAML

## Setup
```bash
pip install -r requirements.txt
cp .env.example .env  # add your GEMINI_API_KEY
python main.py --help
```
