# AI SOC Triage Agent

**The Problem**: Tier-1 SOC analysts burn time manually looking up blocked IPs across threat intel portals

**Solution**: python CLI tool that parses **pfSense firewall** logs, enriches blocked IPs via **AbuseIPDB** and uses Gemini to generate **MITRE ATT&CK-mapped** triage reports

![Low Risk Panel](assets/terminal_demo_1.png)
![High Risk Panel](assets/terminal_demo_2.png)

## Tech stack
`Python 3`, `requests`, `python-dotenv`, `google-genai`, `rich`, `AbuseIPDB API v2` and `Gemini API`.


## How it works

| Stage | What happens |
| --- | --- | 
| Ingest & Parse |  Reads a `sample_pfsense.log`, filters block actions, and deduplicates source IPs with their targeted ports.|
| Threat Intel Enrichment | Queries the AbuseIPDB v2 API for abuse confidence score, country, ISP, and report count.|
| AI Tier-1 Triage |  Sends the enriched context to Gemini (`gemini-3.5-flash-lite`) to return severity, MITRE ATT&CK mapping, attacker assessment, and remediation steps.|
| Output & Reporting | Renders color-coded severity panels in the terminal (`rich`) and exports a ticket-ready `triage_report.md`.|


**Panel Severity Colors:** (0–24 Green |  25–74 Yellow |  75–100 Red)

## Usage

1. Clone the repo and create/activate a venv.

2. Run:

```bash
pip install -r requirements.txt 
```

3. Copy `.env.example` to `.env` and add your  `ABUSEIPDB_API_KEY` and `GEMINI_API_KEY`

4. Run:
```bash
python triage_agent.py
```


## Roadmap/future improvements

- Adding CLI flags via argparse to pass any log file path

- Adding automatic model fallback on 503 errors

- Adding VirusTotal enrichment


## Known Limitations

- Fixed pfSense CSV column positions

- AbuseIPDB free-tier rate limits

- AI triage needs an analyst rather than auto-blocking

## Project Structure

```  
ai-soc-triage-agent/
├── assets/               # Terminal output screenshots for README
├── sample_pfsense.log    # Sample firewall log for testing
├── triage_agent.py       # Main CLI script (parse, enrich, triage, export)
├── triage_report.md      # Generated Markdown report (created on run)
├── .env.example
└── requirements.txt
```