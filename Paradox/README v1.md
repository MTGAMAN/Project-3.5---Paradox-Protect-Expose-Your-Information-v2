# PARADOX — Digital Privacy & OSINT Tool

A cybersecurity tool that operates as both a **privacy protector** and a **digital footprint tracker**. The same features that expose your information can be used to find and remove it. That's the paradox.

---

## Features

| Feature | What it does |
|---|---|
| **Breach Check** | Checks if your email appeared in known data breaches (via HaveIBeenPwned) |
| **Username Hunt** | Searches 25+ platforms to see where a username exists |
| **Data Brokers** | Lists sites that hold personal info + direct removal/opt-out links |
| **Web Footprint** | Searches Google for public mentions of a name or email |

**Two Modes:**
- **HUNT MODE** — Find where your info lives online
- **SHRED MODE** — Same data, but shows removal/opt-out links instead of check links

---

## Setup (5 minutes)

### 1. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 2. (Optional but recommended) Get API keys

**HaveIBeenPwned** — for breach checking
- Go to https://haveibeenpwned.com/API/Key
- Get a key (~$3.50/month or free for personal use)
- Set it: `set HIBP_API_KEY=your_key_here` (Windows) or `export HIBP_API_KEY=your_key_here` (Mac/Linux)

**Google Custom Search** — for web footprint scanning
- Go to https://developers.google.com/custom-search/v1/introduction
- Create an API key + Search Engine ID
- Set: `GOOGLE_API_KEY` and `GOOGLE_CX` environment variables

> The tool works without these keys — breach check and web footprint will be disabled, but username hunt and data broker list work with no API key needed.

### 3. Run the server

```bash
python app.py
```

### 4. Open in browser

```
http://localhost:5000
```

---

## How it works (for your cybersecurity project explanation)

PARADOX uses three real techniques from the OSINT (Open Source Intelligence) field:

1. **API-based breach lookup** — Queries the HaveIBeenPwned database, which aggregates known data breaches
2. **HTTP probing** — Checks platform URLs for username existence based on HTTP status codes (200 = exists, 404 = not found)
3. **Data broker enumeration** — Maintains a curated list of data broker sites and their opt-out pages

The "shredding" is honest — no tool can directly delete your data from the web. But generating the opt-out links and removal requests is exactly how professionals and paid services like DeleteMe operate. PARADOX makes that process transparent and free.

---

## Project structure

```
paradox/
├── app.py          # Flask backend (the brain)
├── index.html      # Frontend UI (the face)
├── requirements.txt
└── README.md
```

---

## Ethical use

This tool is built for:
- Personal privacy auditing (checking your own footprint)
- Cybersecurity education and projects
- Understanding how OSINT works

Do not use it to investigate other people without their consent.
