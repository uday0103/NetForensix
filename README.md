# NetForensix
**Network Forensics & SOC Investigation Platform**

NetForensix is a web-based SOC investigation workspace for authorized PCAP/PCAPNG evidence. It supports authenticated evidence upload, Scapy-based packet summaries, explainable rule detections, alert-to-incident workflows, analyst notes, timelines, and JSON evidence reports.

## Current capabilities

- Supabase email/password authentication.
- Private, owner-scoped PCAP evidence storage.
- PCAP/PCAPNG upload with file size and extension validation.
- SHA-256 evidence integrity hash recorded at upload.
- Scapy parsing: packet count, protocol distribution, source/destination IPs, TCP conversations, DNS queries, and HTTP request metadata.
- Explainable detections:
  - `NET-PORT-SWEEP-001`: multiple initial TCP SYN targets from one source.
  - `NET-DNS-VOLUME-001`: high DNS query-name diversity.
- Supabase-backed alert queue and incident management.
- Analyst notes, investigation timeline, and evidence-linked JSON report export.
- Live dashboard metrics derived from saved captures, analyses, alerts, and incidents.
- Explicit cleanup control for the known `ipv4frags.pcap` test uploads.

## Architecture

- **Frontend:** React + Vite
- **Analysis API:** Python + FastAPI
- **Packet parsing:** Scapy
- **Database, authentication, and object storage:** Supabase
- **Frontend/API hosting:** Vercel
- **Source control and CI:** GitHub

## Data model

The Supabase `public` schema contains:
- `profiles`
- `captures`
- `analyses`
- `alerts`
- `incidents`
- `analyst_notes`

Row Level Security is enabled. User-owned rows are restricted with `auth.uid() = user_id`. PCAP objects are stored in the private `pcap-evidence` bucket under a user-ID folder.

## Required environment variables

Frontend (Vercel build environment):
- `VITE_SUPABASE_URL`
- `VITE_SUPABASE_PUBLISHABLE_KEY`

Analysis API (Vercel runtime environment):
- `SUPABASE_URL`
- `SUPABASE_PUBLISHABLE_KEY`
- `ALLOWED_ORIGINS` (optional; defaults to the production frontend origin)

The API verifies the caller's Supabase access token against Supabase Auth before parsing a capture. Never place a Supabase service-role key in browser code or expose it to the client.

## Deployment

1. Connect this GitHub repository to Vercel.
2. Set the frontend and API environment variables above for the Production environment.
3. Set Supabase Auth Site URL to the deployed frontend origin and add the matching redirect URL.
4. Deploy from `main`.
5. Verify `/api/health` and test an authenticated PCAP upload/analysis.
6. Review the GitHub Actions build workflow after each push.

## Current operational limits

- The private evidence bucket accepts uploads up to 50 MB.
- The current Vercel serverless analysis request is intentionally limited to 4 MB. Larger captures can be stored, but require a separately deployed asynchronous worker before they can be analyzed. Do not treat a stored capture as an analyzed capture.
- The analysis API is authenticated, but production hardening should add rate limiting, request quotas, structured audit logging, and malware/resource isolation for untrusted packet files.
- Current detections are heuristic and intentionally limited. A finding is an investigation lead, not proof of compromise; absence of findings does not prove benign traffic.
- JSON incident exports are evidence snapshots, not digitally signed or court-certified forensic reports.
- Live packet capture is not performed by the browser. It requires a separately authorized endpoint sensor or network tap.

## Security and privacy

- Analyze only network traffic you own or are explicitly authorized to inspect.
- Keep the evidence bucket private and preserve owner-scoped RLS.
- Never commit credentials, service-role keys, production PCAPs, or personally sensitive packet data.
- Treat packet payloads and metadata as untrusted input.
- Validate detections and exported reports before operational use.

## Development

Frontend:
```bash
npm install
npm run dev
npm run build
```

Backend:
```bash
python -m pip install -r requirements.txt
uvicorn backend.main:app --reload
```

Backend tests:
```bash
python -m unittest discover -s backend/tests
```

## License

To be decided.
