import os, secrets, sqlite3, uuid, socket, ipaddress, logging
from pathlib import Path
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor
import httpx
from fastapi import FastAPI, Header, HTTPException, Depends
from pydantic import BaseModel, HttpUrl, Field
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from googleapiclient.http import MediaFileUpload

ROOT = Path(os.getenv("DATA_DIR", "data"))
ROOT.mkdir(parents=True, exist_ok=True)
DB = ROOT / "jobs.db"
LIMIT = int(os.getenv("MAX_VIDEO_BYTES", "1073741824"))
app = FastAPI(title="VideoPublish")
pool = ThreadPoolExecutor(max_workers=1)

def db():
    return sqlite3.connect(DB, timeout=30)

with db() as c:
    c.execute("CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, status TEXT, video_id TEXT, error TEXT)")
    c.execute("UPDATE jobs SET status='failed', error='Interrupted; check YouTube before retrying' WHERE status IN ('queued','downloading','uploading')")

def auth(x_api_key: str = Header(default="")):
    key = os.getenv("API_KEY")
    if not key or not secrets.compare_digest(key.encode(), x_api_key.encode()):
        raise HTTPException(401, "Invalid API key")

class Job(BaseModel):
    url: HttpUrl
    title: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=5000)
    privacy: str = Field(default="private", pattern="^(private|unlisted|public)$")
    made_for_kids: bool

def status(jid, state, video_id=None, error=None):
    with db() as c:
        c.execute("UPDATE jobs SET status=?,video_id=?,error=? WHERE id=?", (state,video_id,error,jid))

def download(url, path):
    u = urlsplit(url)
    allowed = {x.strip().lower() for x in os.getenv("VIDEO_HOSTS","").split(",") if x.strip()}
    if u.scheme != "https" or u.hostname not in allowed or u.username or u.password or u.port not in (None,443):
        raise ValueError("Video origin not allowed")
    for item in socket.getaddrinfo(u.hostname,443,type=socket.SOCK_STREAM):
        if not ipaddress.ip_address(item[4][0]).is_global:
            raise ValueError("Non-public address")
    with httpx.Client(follow_redirects=False, trust_env=False, timeout=60) as client:
        with client.stream("GET",url) as r:
            r.raise_for_status()
            mime = r.headers.get("content-type","").split(";")[0].strip().lower()
            if mime not in ("video/mp4","video/webm","video/quicktime"):
                raise ValueError("Unsupported video content type")
            total = 0
            with path.open("wb") as f:
                for chunk in r.iter_bytes(65536):
                    total += len(chunk)
                    if total > LIMIT:
                        raise ValueError("Video exceeds size limit")
                    f.write(chunk)
            if not total:
                raise ValueError("Empty video")
    return mime

def process(jid, job):
    path = ROOT / (jid + ".video")
    try:
        status(jid,"downloading")
        mime = download(str(job.url),path)
        status(jid,"uploading")
        creds = Credentials(None, refresh_token=os.environ["YOUTUBE_REFRESH_TOKEN"],
            token_uri="https://oauth2.googleapis.com/token",
            client_id=os.environ["YOUTUBE_CLIENT_ID"],client_secret=os.environ["YOUTUBE_CLIENT_SECRET"],
            scopes=["https://www.googleapis.com/auth/youtube.upload"])
        youtube = build("youtube","v3",credentials=creds,cache_discovery=False)
        request = youtube.videos().insert(part="snippet,status",
            body={"snippet":{"title":job.title,"description":job.description},
                  "status":{"privacyStatus":job.privacy,"selfDeclaredMadeForKids":job.made_for_kids}},
            media_body=MediaFileUpload(str(path),mimetype=mime,chunksize=8*1024*1024,resumable=True))
        response = None
        while response is None:
            _, response = request.next_chunk(num_retries=3)
        status(jid,"completed",response["id"])
    except Exception as exc:
        logging.error("Job %s failed: %s",jid,type(exc).__name__)
        status(jid,"failed",error=type(exc).__name__)
    finally:
        path.unlink(missing_ok=True)

@app.get("/health")
def health():
    return {"status":"ok"}

@app.post("/v1/jobs",status_code=202,dependencies=[Depends(auth)])
def submit(job: Job):
    if not all(os.getenv(k) for k in ("YOUTUBE_REFRESH_TOKEN","YOUTUBE_CLIENT_ID","YOUTUBE_CLIENT_SECRET","VIDEO_HOSTS")):
        raise HTTPException(503,"Server not configured")
    jid = str(uuid.uuid4())
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT count(*) FROM jobs WHERE status IN ('queued','downloading','uploading')").fetchone()[0] >= 10:
            raise HTTPException(429,"Queue full")
        c.execute("INSERT INTO jobs VALUES (?, 'queued', NULL, NULL)",(jid,))
    pool.submit(process,jid,job)
    return {"id":jid,"status":"queued"}

@app.get("/v1/jobs/{jid}",dependencies=[Depends(auth)])
def get_job(jid: str):
    with db() as c:
        row = c.execute("SELECT status,video_id,error FROM jobs WHERE id=?",(jid,)).fetchone()
    if not row:
        raise HTTPException(404,"Job not found")
    return {"id":jid,"status":row[0],"video_id":row[1],"youtube_url":f"https://youtu.be/{row[1]}" if row[1] else None,"error":row[2]}
