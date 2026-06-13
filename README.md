# PhishGuard — Email Threat Analyzer

A web-based phishing email detection tool built as part of my MCA final year project. The idea came from how often people fall for phishing scams simply because they can't spot the warning signs. This tool helps by automatically flagging those patterns in any suspicious email.

No machine learning, no paid APIs, no database — just a clean rule-based engine running on Python Flask.

---

## What it does

You paste the email text, click **Analyze Email**, and the app gives you:

- A clear verdict — **Phishing**, **Suspicious**, or **Legitimate**
- A visual threat score (0–100) on a risk meter
- A breakdown of exactly which signals triggered the alert — deceptive language, urgency tactics, brand impersonation, suspicious links, and more

---

## Screenshots

> *(Add a screenshot of the UI here after running the project locally)*

---

## Tech Stack

| Part | Technology |
|---|---|
| Frontend | HTML5, CSS3, Vanilla JavaScript |
| Backend | Python 3, Flask |
| Detection | Custom rule-based engine |
| Fonts | Inter + JetBrains Mono (Google Fonts) |

No frameworks, no machine learning libraries, no external APIs. Everything runs locally.

---

## Detection Logic

The backend scores each email across seven signal categories:

| Signal | Severity | Examples |
|---|---|---|
| Deceptive Language | High | "verify your account", "account will be closed" |
| Brand Impersonation | High | PayPal, Amazon, SBI, Netflix mentioned suspiciously |
| Suspicious URL | High | Shortened links, raw IP addresses, shady TLDs |
| Urgency Tactics | Medium | "act now", "within 24 hours", "final notice" |
| Generic Salutation | Medium | "Dear Customer", "Dear User" instead of your name |
| Punctuation Abuse | Low | 3+ exclamation marks |
| Aggressive Formatting | Low | Multiple ALL CAPS words |

The final verdict uses a cumulative score — not just a single keyword match — so common words don't trigger false positives.

---

## Project Structure

```
phishguard/
├── app.py              ← Flask backend (routes + detection engine)
├── requirements.txt    ← Python dependencies
├── .gitignore          ← Keeps secrets and cache off GitHub
├── README.md           ← This file
└── static/
    ├── index.html      ← Frontend UI
    ├── style.css       ← All styling
    └── script.js       ← API calls + result rendering
```

---

## How to Run Locally

**Step 1 — Clone the repo**
```bash
git clone https://github.com/YOUR_USERNAME/phishguard.git
cd phishguard
```

**Step 2 — Set up a virtual environment** *(recommended)*
```bash
python -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate
```

**Step 3 — Install dependencies**
```bash
pip install -r requirements.txt
```

**Step 4 — Run the app**
```bash
python app.py
```

**Step 5 — Open in browser**
```
http://localhost:5000
```

---

## API Reference

**POST** `/analyze`

Send email text as JSON, get back a structured threat report.

Request:
```json
{
  "email_text": "Dear Customer, your account has been suspended..."
}
```

Response:
```json
{
  "verdict": "Phishing Email",
  "risk": "High Risk",
  "risk_score": 87,
  "score": 11,
  "signals": [
    {
      "category": "Deceptive Language",
      "detail": "Phrases detected: \"verify your account\", \"account will be closed\"",
      "severity": "high"
    },
    {
      "category": "Urgency Tactics",
      "detail": "Pressure words found: urgent, immediately, act now",
      "severity": "medium"
    }
  ]
}
```

---

## Things I Learned Building This

- How phishing emails are structured and what linguistic patterns they follow
- Writing a multi-signal scoring engine instead of simple keyword matching
- Connecting a Flask REST API to a vanilla JS frontend using `fetch()`
- Serving static files correctly in Flask to avoid 404 errors
- How to structure a small full-stack project cleanly

---

## Future Improvements

- Add email header analysis (check SPF/DKIM/DMARC)
- Export the threat report as a PDF
- Add a browser extension version
- Build a history log with local storage

---

## License

MIT License — free to use, modify, and distribute.
