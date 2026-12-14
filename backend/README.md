# NetForensix Analysis API

FastAPI + Scapy backend for bounded PCAP/PCAPNG parsing and rule-based triage.

## Deploy
Create a Python web service from this repository with `backend` as the root directory. Build command: `pip install -r requirements.txt`. Start command: `uvicorn main:app --host 0.0.0.0 --port $PORT`. Set `ALLOWED_ORIGINS` to `https://net-forensix.vercel.app`.

## Endpoints
- `GET /health`
- `POST /analyze` — multipart form field `file`, maximum 50 MB.

This first version parses an uploaded file in memory and returns an analysis JSON response. It does not persist results to Supabase yet. Treat findings as triage signals, not proof of malicious activity.
