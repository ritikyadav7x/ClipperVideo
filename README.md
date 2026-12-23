# VideoPublish
Authenticated asynchronous REST API for authorized direct HTTPS video files.

## Setup
Enable YouTube Data API v3 in Google Cloud. Create a desktop OAuth client, save its JSON locally as client_secret.json, install requirements and run python authorize.py on your desktop. Keep the printed refresh token secret. Copy .env.example to .env and configure credentials, a random API key, and comma-separated trusted video origin hostnames.

```sh
docker build -t videopublish .
docker run --env-file .env -p 127.0.0.1:8000:8000 -v videopublish-data:/app/data videopublish
```

## API
```sh
curl -X POST http://localhost:8000/v1/jobs -H 'X-API-Key: YOUR_KEY' -H 'Content-Type: application/json' -d '{"url":"https://media.example.com/video.mp4","title":"My video","privacy":"private","made_for_kids":false}'
curl http://localhost:8000/v1/jobs/JOB_ID -H 'X-API-Key: YOUR_KEY'
```
GET /health and /docs are available. Jobs return 202 and can be polled. Video files are deleted after processing; SQLite stores status. Only direct MP4, WebM and QuickTime responses are supported, not webpage URLs. Redirects are disabled. Use only videos you own or have permission to publish. Google may restrict uploads from unverified API projects to private visibility.

## Deployment limits
Single process/worker only. Queue is in memory; interrupted jobs are marked failed on restart. Check YouTube before retrying interrupted uploads. Use trusted origins only and enforce network-level egress restrictions against internal networks (DNS checks alone do not prevent DNS rebinding). Add HTTPS reverse proxy, disk quotas, monitoring, durable queue and retention policy before public production deployment. Never commit credentials.
