CREATE TABLE IF NOT EXISTS publishing_uploads (
  id TEXT PRIMARY KEY,
  owner_subject TEXT NOT NULL,
  object_key TEXT NOT NULL UNIQUE,
  multipart_upload_id TEXT NOT NULL,
  file_name TEXT NOT NULL,
  content_type TEXT NOT NULL,
  file_size INTEGER NOT NULL,
  fingerprint TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'uploading',
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS publishing_uploads_owner
  ON publishing_uploads (owner_subject, created_at);

CREATE TABLE IF NOT EXISTS publishing_jobs (
  id TEXT PRIMARY KEY,
  owner_subject TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  source_key TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  tags_json TEXT NOT NULL,
  visibility TEXT NOT NULL,
  publish_at TEXT,
  status TEXT NOT NULL,
  progress INTEGER NOT NULL DEFAULT 0,
  youtube_video_id TEXT,
  error TEXT,
  upload_session_url TEXT,
  upload_offset INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (owner_subject, channel_id, fingerprint)
);

CREATE INDEX IF NOT EXISTS publishing_jobs_owner
  ON publishing_jobs (owner_subject, created_at DESC);
