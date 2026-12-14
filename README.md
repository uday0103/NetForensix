# NetForensix
**Network Forensics & SOC Investigation Platform**

> Turning Network Traffic into Security Intelligence.

NetForensix is a browser-based SOC investigation platform focused on authorized PCAP/PCAPNG uploads, network traffic analysis, evidence-based detection, and incident management.

## Project status
Early scaffold. The repository currently contains the initial project structure and development plan; packet parsing, authentication, detections, and incident workflows are not implemented yet.

## Planned capabilities
- Secure analyst authentication and role-aware access
- PCAP/PCAPNG upload and analysis
- Protocol, endpoint, DNS, and TCP conversation summaries
- Explainable detection rules with evidence and severity
- Alert triage, incident tracking, analyst notes, and timelines
- CSV/PDF investigation reports

## Architecture
- **Frontend:** React + Vite
- **API:** Python + FastAPI
- **Packet parsing:** Scapy (server-side, isolated analysis worker)
- **Database and file storage:** Supabase (PostgreSQL + Storage)
- **Source control:** GitHub

Live network monitoring is a later phase and will require an explicitly authorized sensor/agent. A normal browser application cannot passively capture arbitrary network traffic.

## Repository layout
```text
frontend/       React web application
backend/        FastAPI API and analysis services
supabase/       SQL migrations and database policies
docs/           Architecture, detection logic, and runbooks
samples/        Documentation only; do not commit sensitive PCAPs
```

## Security principles
- Analyze only traffic you own or are explicitly authorized to inspect.
- Treat uploaded captures as untrusted files; enforce size/type limits and isolate parsing.
- Never label an IP or packet as malicious based on a single weak indicator.
- Keep detection evidence, rule version, and analyst disposition auditable.
- Never commit secrets, API keys, credentials, or sensitive packet captures.

## Development roadmap
1. Repository scaffold and architecture
2. Supabase schema, authentication, and private capture storage
3. PCAP upload API and safe parsing pipeline
4. Traffic summaries and explainable detection rules
5. Alert and incident workflows
6. Reports, tests, deployment, and demo dataset

## License
To be decided.
