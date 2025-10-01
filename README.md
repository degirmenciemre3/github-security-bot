# GitHub Security Bot — Local Go Prototype

Minimal local prototype implementing PRD v1 endpoints with an in-memory queue and mock results.

## Requirements
- Go 1.22+

## Run
```bash
# from repo root
go run ./cmd/server
# or specify port (with or without colon)
PORT=8080 go run ./cmd/server
```

## Endpoints
- POST `/api/v1/scans` — create scan
```json
{
  "repository": {"url": "https://github.com/org/repo", "branch": "main"},
  "scan_options": {"scan_types": ["sast","sca","secrets","container"]}
}
```
Response 202:
```json
{ "scan_id": "...", "status": "queued", "links": {"self":"/api/v1/scans/{id}","status":"/api/v1/scans/{id}/status","results":"/api/v1/scans/{id}/results"} }
```

- GET `/api/v1/scans` — list scans
- GET `/api/v1/scans/{id}` — scan details
- GET `/api/v1/scans/{id}/status` — scan status
- GET `/api/v1/scans/{id}/results` — mock results (SARIF-like)
- GET `/api/v1/health` — health check

## Notes
- In-memory queue and storage; data resets on restart.
- Simple token bucket rate limiter per client IP (capacity 20, refill 5/s).
