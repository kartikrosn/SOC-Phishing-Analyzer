# Phishing Email Analysis Tool (Enterprise SOC Edition)

A fully automated, production-ready Phishing Email Analyzer built with Python, Flask, and the Gmail API. It operates like a real-world SOC monitoring system, scanning an inbox in real-time for new unread emails, downloading them, analyzing headers, IOCs, and attachments, and generating an automated risk score against advanced Threat Intelligence platforms.

## Core Features
1. **Real-time Gmail Polling**: Seamlessly integrates via OAuth 2.0 to fetch unread emails asynchronously every 30 seconds.
2. **Static Email Analysis**: Evaluates SPF, DKIM, DMARC, spoofing attempts, and URL heuristics (shorteners/punycode).
3. **Advanced Threat Intel Integration**: Native API rate-limiting handling and exponential backoff for checking IPs, Domains, and URLs (AbuseIPDB, URLScan).
4. **Automated Attachment Hashing**: Securely extracts, isolates, and hashes email attachments (`MD5`, `SHA256`).
5. **VirusTotal Sandbox Verification**: Auto-uploads hashes and queries the VT API to check for pre-indexed malware signatures.
6. **Persistent SQLite Dashboard**: Tracks history, analysis summaries, and scores in a `soc_database.db` exposed via a clean HTML dashboard.

---

## 🚀 Setup Instructions

### 1. Requirements Installation
Ensure you have Python 3.10+ installed.

```bash
git clone <your-repo>
cd phishing_analyzer
pip install -r requirements.txt
```

### 2. Configure the Gmail API
To poll an inbox automatically, you must configure Google Cloud Console OAuth.
*(Please reference `GMAIL_SETUP.md` for a comprehensive step-by-step guide on generating your `credentials.json` file).*

Place your `credentials.json` directly into this root folder.

### 3. Setup API Keys
Copy the example environment template and populate it with your API keys:

```bash
cp .env.example .env
```
Open `.env` and fill in:
- `VT_API_KEY` (VirusTotal)
- `ABUSEIPDB_API_KEY` (AbuseIPDB)
- `URLSCAN_API_KEY` (URLScan)

### 4. Running the Tool

Start the Flask server. On the first run, a browser window will pop up to authenticate with your Google Account for the Gmail API.

```bash
python app.py
```

- Local Server: http://127.0.0.1:5000
- A background process will immediately begin fetching any unread emails and processing them silently.
- Navigate to the Dashboard to see real-time classifications populating.

### Project Structure
- `app.py`: Central orchestrator, Flask routing, and background thread management.
- `modules/email_fetcher.py`: Real-time polling via Gmail API.
- `modules/parser.py`: Pure .eml and raw bytes parsing.
- `modules/threat_intel.py`: TI connectors (Robust Error Handling built-in).
- `modules/attachment_analyzer.py`: Blob downloading and VirusTotal querying.
- `modules/database.py`: SQLite operations.
