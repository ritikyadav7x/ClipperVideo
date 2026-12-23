CREATE TABLE IF NOT EXISTS oauth_states (
  state TEXT PRIMARY KEY,
  owner_subject TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS oauth_states_expires_at
  ON oauth_states (expires_at);

CREATE TABLE IF NOT EXISTS youtube_channels (
  owner_subject TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  title TEXT NOT NULL,
  thumbnail_url TEXT,
  token_ciphertext TEXT NOT NULL,
  token_iv TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (owner_subject, channel_id)
);

CREATE INDEX IF NOT EXISTS youtube_channels_owner
  ON youtube_channels (owner_subject);
