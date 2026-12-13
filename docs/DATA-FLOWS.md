# Data flows and security

What Nightshift sends where, what it stores, and how it is protected. Written
for security and privacy reviews.

## Summary

| Destination | What is sent | When | How to avoid it |
|---|---|---|---|
| **LLM provider** | Full alert content (see below) | When an alert is AI-scanned | Use a local LLM |
| **LLM provider** | Detection rules without ATT&CK tags: name, description, use case, detection logic | Only when an analyst chooses **Suggest with AI** under Detection Coverage | Use a local LLM, or map tagged rules only |
| **Threat-intelligence services** | Public indicators only (public IPs, domains, URLs, hashes, emails, CVE IDs) | When an alert is AI-scanned | Do not configure those services |
| **Your SOAR** | Case title, description with the AI analysis, indicators | On escalation | Choose "none" |
| **Your Wazuh API** | Your Wazuh API credentials | Health check every 15 s | Leave the API settings empty |
| **Your Wazuh indexer** | Read-only searches for the alert's accounts, hosts, addresses and files, with the read-only account you set | When an alert is AI-scanned (or on demand), if the indexer is set under Integrations | Leave the indexer settings empty, or set the SIEM investigation to Off |
| **LLM provider** | Summaries of those search results (counts, rule names, accounts, addresses, a few log lines) | Same, for Agent 2's follow-up choices and summary, and the verdict | Use a local LLM |
| **LLM provider** | An analyst's Ask Nightshift question, the open alert's rule and entities if they keep it attached, the results of the searches it ran, and for a follow-up the last 4 questions and answers of the same conversation | When an analyst asks a question | Use a local LLM |
| **MITRE's ATT&CK repository** (raw.githubusercontent.com) | Nothing about you: a download of MITRE's public ATT&CK data | Once a day, and only a new ATT&CK release is downloaded | `MITRE_AUTO_UPDATE=false` |
| **BlueSec's image registry** | Your registry account, to download the Nightshift images (no alert or configuration data) | Installing and upgrading, small package only | Use the full package |
| **BlueSec** (otherwise) | Nothing | Never | — |

Nightshift has no telemetry: the running application makes no calls to BlueSec. All
fonts are bundled. The MITRE ATT&CK data is bundled too (the newest release at the time
of the Nightshift release) and, unless turned off, kept up to date from MITRE's official
repository.

## Which alerts are analyzed

An alert is sent to the AI pipeline when its severity falls within the thresholds set
under **LLM Settings** (and it is less than 5 minutes old), or when an analyst starts a
scan manually. All other alerts are only stored.

## LLM provider

The administrator chooses the provider under **LLM Settings**: Nebius, OpenAI,
Anthropic, Google Gemini, any OpenAI-compatible endpoint, or a **local model**
(e.g. Ollama or vLLM on your network).

- **Extraction (agent 1)** receives the alert's full content as received from the SIEM.
  This can include host names, user names, IP addresses, command lines, file paths and
  log lines.
- **SIEM investigation (agent 2)** searches your Wazuh indexer, read-only, around the alert:
  the same account's and address's history, what happened on the host just before and after,
  how widespread a file or program is. Its model (Agent-02 in LLM Settings, by default
  Agent-01's) receives the alert (rule, time, entities and an excerpt of its fields) and the
  answers to the searches, to write the questions to ask for this alert and to summarise the
  answers. It never writes a query: each question comes back as a structured search that
  Nightshift checks (every value searched for must appear in the alert or in results already
  found; time windows and the number of searches are capped) before running it read-only.
  The searches themselves never leave your network; their answers reach the model.
- **Verdict (agent 3)** receives the alert, the extracted indicators, the
  threat-intelligence results, internal statistics (how often the rule fired, on
  which hosts) and the SIEM investigation's findings.

With a cloud provider, this data leaves your network and is subject to the provider's
terms. With a local model, nothing leaves your network.

**Rules mapping.** Imported rule files are read on the Nightshift server; nothing is sent
anywhere to map the ATT&CK tags they already carry. Only when an analyst asks for AI
suggestions for untagged rules does a model receive those rules' names, descriptions, use
cases and detection logic: the verdict model (agent 3), unless an administrator chose another
model for rules mapping in LLM Settings (cloud or local, like the other agents). The page names the model and says
whether the rules leave your network before anything is sent, and no suggestion counts
until an analyst accepts it.

## Threat-intelligence services

Used only for services that have an API key configured under **CTI Configuration**: a
service without a key is never contacted. (Services with a free tier, such as NVD or
EmailRep, also need their free key to be enabled.) The services are
VirusTotal, AbuseIPDB, URLScan, AlienVault OTX, Hybrid Analysis, MxToolbox,
GreyNoise, ThreatFox/abuse.ch, Shodan, EmailRep, NVD, and any custom source you add.

Only indicators that are meaningful outside your network are looked up:

- IP addresses that are publicly routable (private, loopback, reserved and multicast
  ranges are never sent);
- domains with public top-level domains (internal names are skipped), URLs;
- file hashes, email addresses, CVE identifiers.

Host names, user names, file paths and registry keys are analyzed locally and never sent.

## Stored data

| Data | Where | Protection |
|---|---|---|
| Alerts, AI results, settings | PostgreSQL (Docker volume) | Server access only |
| Imported rule sets (rules, their ATT&CK mapping) | PostgreSQL | Visible only to the analyst who imported them, unless they share them with the team |
| Ask Nightshift questions, with the searches they ran and the answers | PostgreSQL, kept 365 days | Each analyst sees only their own; clearing the list hides them but keeps the record of who searched what |
| Ask Nightshift conversations (a title, the owner, the alert it started from) | PostgreSQL, kept 365 days after the last question | Private to their owner: no other account, administrators included, can list, open, rename, delete or continue them in the app; deleting one hides it, its questions stay in the record |
| Agent 2's SIEM investigation (searches, counts, a few events per search) | PostgreSQL, with the alert's AI results | Same as the alert |
| API keys, passwords, intake tokens entered in the UI | PostgreSQL | **Encrypted** (Fernet: AES-128-CBC + HMAC-SHA256) with the installation key `NIGHTSHIFT_SECRET_KEY` |
| Accounts | PostgreSQL (Keycloak) | Password hashes (Keycloak) |
| Internal service passwords, encryption key | `/opt/nightshift/nightshift.env` | Readable by root only |
| Backups | `/opt/nightshift/backups` (or your target) | Readable by root only; contain the configuration secrets |

The database itself is not encrypted at rest: use encrypted disks if required.
Secrets are never returned by the API: the interface shows `••••` and keeps the stored
value unless a new one is typed. A stored secret is only ever sent to the address it was
saved with.

## In transit

- Browsers and SIEMs connect over HTTPS (TLS 1.2/1.3), with HTTP redirected to HTTPS.
- Connections to cloud LLM and threat-intelligence services use HTTPS.
- Services talk to each other over a private Docker network on the same server; only
  the web entry point is published.

## Access control

- Sign-in through the built-in Keycloak identity server (OpenID Connect, authorization
  code flow with PKCE). Accounts lock temporarily after 10 failed attempts.
- Every API call and the live-update channel require a valid, unexpired token issued to
  Nightshift. Administrative functions require the Administrator role.
- Keycloak's own administration console is not reachable from outside unless enabled.
- SIEMs authenticate with a per-source intake token (shown once, stored encrypted,
  replaceable at any time); intake is rate-limited per sender.
- Security headers on every page (HSTS, no MIME sniffing, no framing by other sites).
