# ReconMaster Pro - Passive HTTP Recon Suite

> Automated reconnaissance workflows for Burp Suite Community Edition (Powered by the modern Montoya API)

ReconMaster Pro is an offline, high-performance target reconnaissance extension for Burp Suite. It passively collects and analyzes traffic to map your target's attack surface without triggering external lookups or violating privacy constraints.

## Features

| Module | Description |
|--------|-------------|
| **Smart Endpoint Discovery** | Passively extracts and clusters API endpoints (e.g. mapping `/api/users/{id}`), scoring them by security risk. |
| **Attack Surface Timeline** | Tracks target changes over time in an embedded SQLite database, alerting you on new or removed endpoints. |
| **Tech Stack Fingerprinting** | Offline framework detection with library version matching against an embedded CVE database. |
| **GraphQL Schema Extractor** | Auto-discovers GraphQL endpoints and builds schema visualization trees. |
| **Secrets Scanner** | Shannon entropy calculations paired with strict regex context heuristics. |
| **CORS Hunter** | Passive auditing for wildcard, null origin, and credentials misconfigurations with PoC generator. |
| **Cloud Assets Aggregator** | Detects public S3, Azure Blob, and Google Cloud Storage buckets in JS/HTML/CSP headers. |
| **Report Generator** | Offloads report compilation to a background thread to generate HTML, JSON, CSV, or Markdown. |
| **🤖 AI Security Analyst** | Feeds all collected recon data into an AI model (Burp AI by default, or Google Gemini, DeepSeek, local Ollama) to generate a prioritized attack surface report with exploitation recommendations. |

## 🤖 AI Security Analyst

The **AI Assistant** tab gives you an autonomous AI-powered analyst that reviews all recon findings collected by ReconMaster Pro and generates a structured security assessment.

### How It Works
1. Configure which modules to include (Technologies & CVEs, Endpoints, CORS, GraphQL, Cloud Assets, Secrets).
2. Select an AI provider in **Settings** — supports **Burp AI** (default), **Google Gemini**, **DeepSeek**, and **Ollama** (local).
3. Click **Analyze Attack Surface** — the AI agent receives your recon data and returns a prioritized report with:
   - Critical vulnerabilities and exploitation paths
   - Risk-ranked findings per module
   - Concrete command-line PoC examples
   - Remediation recommendations

### Privacy & OpSec
| Mode | Privacy |
|------|---------|
| **Local (Ollama)** | 🛡️ All data stays on your machine — recommended for confidential engagements |
| **Cloud (Burp AI / Gemini / DeepSeek)** | ⚠️ Findings are transmitted to the cloud API — use masking options |

Enable **Mask Secrets** and **Mask Domains** in Settings to anonymize sensitive values before transmission.

### Supported AI Providers
- **Burp AI** (default) - requires Burp Suite Professional with AI enabled; tick "Use AI" for this extension in Extensions > Installed
- **Google Gemini** - gemini-3.5-flash-lite (default), gemini-3.1-flash-lite, gemini-3.6-flash, gemini-3.8-flash
- **DeepSeek** — deepseek-chat, deepseek-reasoner
- **Ollama (Local)** — llama3, mistral, codellama, and any locally hosted model

## Burp Scanner integration (Professional)

On Burp Suite Professional the extension also registers Scanner checks, so findings appear as
issues in Burp's issue list next to its own:

- **Passive check** - CORS misconfigurations, exposed secrets (redacted), components with known
  CVEs (only when the version is known), cloud storage references. It never sends requests.
- **Active check** - CORS origin probes and GraphQL introspection, only when **Active scanning**
  is enabled in the extension settings.

On Burp Suite Community Edition these checks are not registered; all panels work as before.

## Requirements
* Java 17+ (JDK runtime)
* Burp Suite 2025.8+ (Montoya API level used by the extension); Scanner integration and Burp AI need Burp Suite Professional

## Installation

### Via BApp Store (Recommended)
1. In Burp Suite: **Extensions** → **BApp Store**
2. Search for **"ReconMaster Pro"**
3. Click **Install**

### Manual Installation
1. Compile the JAR using Maven or download the release version:
   ```bash
   mvn clean package
   ```
2. In Burp Suite: **Extensions** → **Installed** → **Add**
3. Select extension type **Java** and choose the shaded JAR: `target/reconmaster-pro-1.1.1-jar-with-dependencies.jar`

## Configuration
Open Burp's **Settings** window and search for **ReconMaster** (or click **Provider & API key settings...** in the AI Assistant tab):

| Setting | Default | Description |
|---------|---------|-------------|
| Entropy threshold | 4.0 | Sensitivity limit for the secrets detection scanner |
| Active scanning | Off | Burp Scanner (Professional): run CORS origin probes and GraphQL introspection as active checks |
| Timeline window | 60 min | Time window for active changes analysis |
| Export format | HTML | Default report export format |
| AI Provider | Burp AI | AI backend for the AI Analyst (`BURP_AI`, `GOOGLE`, `DEEPSEEK`, `LOCAL`) |
| AI Model | gemini-3.5-flash-lite | Model name sent to third-party providers (ignored for Burp AI) |
| AI API Key | — | Your API key for the selected cloud provider |
| Mask Secrets | On | Anonymize detected secrets before sending to AI |
| Mask Domains | On | Replace real hostnames with placeholders before sending to AI |
| Local AI URL | http://localhost:11434/v1 | OpenAI-compatible endpoint for local inference (Ollama) |

## Tech Stack
* **Burp Suite Montoya API** (`2026.4`)
* **Java 17** (LTS Features)
* **Gson** (`2.10.1`) — JSON parsing
* **SQLite JDBC** (`3.45.0.0`) — Asynchronous local database storage
* **GitHub Actions** — CI/CD Maven builder

## Author
Przemysław Majdak (przemyslvw) · [baluarte.pl](https://baluarte.pl) · majdak.przemyslaw@gmail.com

## License
This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
