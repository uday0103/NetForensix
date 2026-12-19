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
  - `NET-PORT-SWEEP-001`: multiple initial TCP SYN targets from one source (vertical scan heuristic).
  - `NET-HOST-SWEEP-001`: initial TCP SYNs from one source to at least 10 distinct hosts on the same destination port (horizontal scan heuristic).
  - `NET-DNS-VOLUME-001`: high DNS query-name diversity.
  - `NET-DNS-LONG-LABEL-001`: repeated unusually long DNS labels (heuristic).\n  - `NET-DNS-TUNNEL-001`: at least five distinct names under one suffix with long, high-entropy leading labels (heuristic).
  - `NET-HTTP-SENSITIVE-PATH-001`: requests to sensitive/common probe paths.
- MITRE ATT&CK tactic/technique references are attached where the heuristic mapping is appropriate.
- Supabase-backed alert queue and incident management.
- Analyst notes, investigation timeline, and evidence-linked JSON report export.
- Live dashboard metrics derived from saved captures, analyses, alerts, and incidents.
- Explicit cleanup control for the known `ipv4frags.pcap` test uploads.

- SOC reports dashboard with severity and incident lifecycle summaries plus CSV alert export.
- Incident list filtering by severity and lifecycle status.
- Best-effort per-user/client analysis API throttle: 12 requests per 60 seconds by default.

## Architecture

- **Frontend:** React + Vite
- **Analysis API:** Python + FastAPI
- **Packet parsing:** Scapy
- **Database, authentication, and object storage:** Supabase
- **Frontend hosting:** Vercel
- **Hosted analysis API:** Render (Docker blueprint included)
- **Source control and CI:** GitHub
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
- `VITE_ANALYSIS_API_URL` (optional; set to the Render service origin to enable the 50 MB hosted API)

Analysis API (Render service environment):
- `SUPABASE_URL`
- `SUPABASE_PUBLISHABLE_KEY`
- `ALLOWED_ORIGINS` (optional; defaults to the production frontend origin)

The API verifies the caller's Supabase access token against Supabase Auth before parsing a capture. Never place a Supabase service-role key in browser code or expose it to the client.

## Deployment

1. Connect this GitHub repository to Vercel for the React frontend.
2. In Render, create a new Blueprint from this repository and apply `render.yaml`. Set `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, and `ALLOWED_ORIGINS` as prompted.
3. After Render creates the service, copy its HTTPS origin and add it to Vercel as `VITE_ANALYSIS_API_URL` (no trailing slash), then redeploy the frontend.
4. Keep `VITE_SUPABASE_URL` and `VITE_SUPABASE_PUBLISHABLE_KEY` configured in Vercel.
5. Set Supabase Auth Site URL to `https://net-forensix.vercel.app` and add the matching redirect URL.
6. Verify the Render `/health` endpoint and test an authenticated PCAP upload/analysis.
7. Review the GitHub Actions workflow after each push.

## Current operational limits

- The private evidence bucket accepts uploads up to 50 MB.
- The included Render Docker service accepts captures up to 50 MB. Until Render is deployed and `VITE_ANALYSIS_API_URL` is configured in Vercel, the Vercel fallback remains limited to 4 MB. The Render free tier may spin down when idle.
- The analysis API verifies Supabase access tokens. Production hardening should still add rate limiting, request quotas, structured audit logging, and stronger resource isolation for untrusted packet files.
- Current detections are heuristic and intentionally limited. DNS tunneling detection can also flag legitimate telemetry and tracking; analyst validation is required. A finding is an investigation lead, not proof of compromise; absence of findings does not prove benign traffic.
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

The project-wide license is pending a dependency-compatibility review. The backend currently depends on Scapy (GPL-2.0-only) and python-multipart (Apache-2.0). These licenses are not compatible for a combined derivative work under GPL-2.0-only, so this repository does not yet declare a project-wide license.

Third-party components remain subject to their respective licenses. Do not assume this repository is available for reuse, modification, or redistribution under an open-source license until a root-level `LICENSE` file is published.

The maintainer's intended direction is GPL-2.0-only while retaining Scapy. Before publishing that license, the multipart dependency and all direct dependencies and source provenance must be reviewed and any incompatible combination resolved.
