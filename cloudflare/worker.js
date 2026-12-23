const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const YOUTUBE_CHANNELS_URL = 'https://youtube.googleapis.com/youtube/v3/channels';
const YOUTUBE_UPLOADS_URL = 'https://www.googleapis.com/upload/youtube/v3/videos';
const UPLOAD_CHUNK_SIZE = 8 * 1024 * 1024;
const MAX_SOURCE_SIZE = 50 * 1024 * 1024 * 1024;
const GOOGLE_SCOPES = [
  'https://www.googleapis.com/auth/youtube.readonly',
  'https://www.googleapis.com/auth/youtube.upload',
].join(' ');

const json = (body, status = 200) =>
  Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } });

function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(
    atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=')),
    character => character.charCodeAt(0),
  );
}

function encodeBase64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function randomToken(size = 32) {
  return encodeBase64Url(crypto.getRandomValues(new Uint8Array(size)));
}

async function accessClaims(request, env) {
  const token = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!token || !env.ACCESS_ISSUER || !env.ACCESS_AUD) throw new Error('Unauthorized');

  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Unauthorized');
  const [encodedHeader, encodedClaims, signature] = parts;
  const header = JSON.parse(new TextDecoder().decode(decodeBase64Url(encodedHeader)));
  const claims = JSON.parse(new TextDecoder().decode(decodeBase64Url(encodedClaims)));
  const now = Date.now() / 1000;
  if (
    header.alg !== 'RS256' ||
    claims.iss !== env.ACCESS_ISSUER ||
    !Array.isArray(claims.aud) ||
    !claims.aud.includes(env.ACCESS_AUD) ||
    !(claims.exp > now) ||
    (claims.nbf !== undefined && claims.nbf > now) ||
    typeof claims.sub !== 'string' ||
    !claims.sub
  ) {
    throw new Error('Unauthorized');
  }

  const response = await fetch(`${env.ACCESS_ISSUER}/cdn-cgi/access/certs`);
  if (!response.ok) throw new Error('Unauthorized');
  const { keys } = await response.json();
  const jwk = keys.find(key => key.kid === header.kid);
  if (!jwk) throw new Error('Unauthorized');
  const key = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify'],
  );
  const valid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    key,
    decodeBase64Url(signature),
    new TextEncoder().encode(`${encodedHeader}.${encodedClaims}`),
  );
  if (!valid) throw new Error('Unauthorized');
  return claims;
}

function requireDatabase(env) {
  if (!env.DB) throw new Error('Database not configured');
  return env.DB;
}

function requireOAuthConfig(env) {
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !env.GOOGLE_TOKEN_ENCRYPTION_KEY) {
    throw new Error('Google OAuth is not configured');
  }
}

async function encryptionKey(env) {
  const bytes = decodeBase64Url(env.GOOGLE_TOKEN_ENCRYPTION_KEY.trim());
  if (bytes.length !== 32) throw new Error('Invalid encryption key');
  return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function encryptToken(token, owner, channelId, env) {
  const key = await encryptionKey(env);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(`${owner}:${channelId}`) },
    key,
    new TextEncoder().encode(token),
  );
  return { iv: encodeBase64Url(iv), ciphertext: encodeBase64Url(new Uint8Array(ciphertext)) };
}

async function decryptToken(record, owner, env) {
  const key = await encryptionKey(env);
  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: decodeBase64Url(record.token_iv),
      additionalData: new TextEncoder().encode(`${owner}:${record.channel_id}`),
    },
    key,
    decodeBase64Url(record.token_ciphertext),
  );
  return new TextDecoder().decode(plaintext);
}

function validString(value, maximum, allowEmpty = false) {
  return typeof value === 'string' && value.length <= maximum &&
    (allowEmpty || value.trim().length > 0);
}

function publishingMetadata(payload) {
  if (
    !payload ||
    !validString(payload.title, 100) ||
    !validString(payload.description ?? '', 5000, true) ||
    !Array.isArray(payload.tags) ||
    payload.tags.length > 500 ||
    !payload.tags.every(tag => validString(tag, 100)) ||
    payload.tags.reduce((length, tag) => length + tag.length, 0) > 500 ||
    !['private', 'unlisted', 'public'].includes(payload.visibility ?? 'private') ||
    !Array.isArray(payload.channelIds) ||
    !payload.channelIds.length ||
    payload.channelIds.length > 50 ||
    !payload.channelIds.every(id => typeof id === 'string' && /^[\w-]{1,128}$/.test(id)) ||
    new Set(payload.channelIds).size !== payload.channelIds.length ||
    !validString(payload.fingerprint, 256)
  ) {
    throw new Error('Invalid publishing details');
  }
  const publishAt = payload.publishAt || null;
  if (publishAt !== null && (typeof publishAt !== 'string' ||
    !Number.isFinite(Date.parse(publishAt)) ||
    Date.parse(publishAt) <= Date.now())) {
    throw new Error('Scheduled publish time must be in the future');
  }
  return {
    title: payload.title.trim(),
    description: payload.description ?? '',
    tags: payload.tags.map(tag => tag.trim()).filter(Boolean),
    visibility: publishAt ? 'private' : (payload.visibility ?? 'private'),
    publishAt: publishAt ? new Date(publishAt).toISOString() : null,
    channelIds: [...new Set(payload.channelIds)],
    fingerprint: payload.fingerprint,
  };
}

async function createSourceUpload(request, env, owner) {
  const body = await request.json();
  if (
    !validString(body.fileName, 255) ||
    !validString(body.contentType, 100) ||
    !/^video\/(mp4|webm|quicktime)$/.test(body.contentType) ||
    !Number.isSafeInteger(body.fileSize) ||
    body.fileSize < 1 ||
    body.fileSize > MAX_SOURCE_SIZE ||
    !validString(body.fingerprint, 256)
  ) throw new Error('Invalid video source');
  if (!env.SOURCE) throw new Error('Source storage not configured');

  const id = randomToken(18);
  const objectKey = `publishing/${id}`;
  const multipart = await env.SOURCE.createMultipartUpload(objectKey, {
    httpMetadata: { contentType: body.contentType },
  });
  try {
    await requireDatabase(env).prepare(
      `INSERT INTO publishing_uploads
       (id, owner_subject, object_key, multipart_upload_id, file_name, content_type,
        file_size, fingerprint, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'uploading', ?)`,
    ).bind(
      id,
      owner,
      objectKey,
      multipart.uploadId,
      body.fileName,
      body.contentType,
      body.fileSize,
      body.fingerprint,
      Date.now(),
    ).run();
  } catch (error) {
    await multipart.abort();
    throw error;
  }
  return json({ uploadId: id, chunkSize: UPLOAD_CHUNK_SIZE });
}

async function uploadSourcePart(request, env, owner, uploadId, partNumber) {
  if (!env.SOURCE || !Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10000) {
    throw new Error('Invalid upload part');
  }
  const db = requireDatabase(env);
  const upload = await db.prepare(
    `SELECT object_key, multipart_upload_id, file_size, status
     FROM publishing_uploads WHERE id = ? AND owner_subject = ?`,
  ).bind(uploadId, owner).first();
  if (!upload || upload.status !== 'uploading') throw new Error('Upload not found');
  const part = await env.SOURCE.resumeMultipartUpload(
    upload.object_key,
    upload.multipart_upload_id,
  ).uploadPart(partNumber, request.body);
  return json({ partNumber, etag: part.etag });
}

async function completeSourceUpload(request, env, owner, uploadId) {
  if (!env.SOURCE) throw new Error('Source storage not configured');
  const db = requireDatabase(env);
  const upload = await db.prepare(
    `SELECT object_key, multipart_upload_id, content_type, file_size, fingerprint, status
     FROM publishing_uploads WHERE id = ? AND owner_subject = ?`,
  ).bind(uploadId, owner).first();
  if (!upload) throw new Error('Upload not found');

  const body = await request.json();
  const metadata = publishingMetadata(body);
  if (upload.fingerprint !== metadata.fingerprint) {
    throw new Error('Upload fingerprint does not match publishing details');
  }
  if (upload.status === 'uploading') {
    const parts = body?.parts;
    if (!Array.isArray(parts) || !parts.length || parts.length > 10000) {
      throw new Error('Invalid multipart upload');
    }
    const normalized = parts.map(part => ({
      partNumber: Number(part.partNumber),
      etag: part.etag,
    })).sort((a, b) => a.partNumber - b.partNumber);
    if (
      normalized.some((part, index) =>
        !Number.isInteger(part.partNumber) ||
        part.partNumber !== index + 1 ||
        typeof part.etag !== 'string' ||
        !part.etag
      )
    ) throw new Error('Invalid multipart upload parts');

    await env.SOURCE.resumeMultipartUpload(
      upload.object_key,
      upload.multipart_upload_id,
    ).complete(normalized);
    await db.prepare(
      `UPDATE publishing_uploads SET status = 'complete'
       WHERE id = ? AND owner_subject = ? AND status = 'uploading'`,
    ).bind(uploadId, owner).run();
  }
  const completedSource = await env.SOURCE.head(upload.object_key);
  if (!completedSource || completedSource.size !== upload.file_size) {
    throw new Error('Uploaded video size does not match the selected file');
  }

  const { results: channels = [] } = await db.prepare(
    `SELECT channel_id FROM youtube_channels
     WHERE owner_subject = ? AND channel_id IN (${metadata.channelIds.map(() => '?').join(',')})`,
  ).bind(owner, ...metadata.channelIds).all();
  const authorized = new Set(channels.map(channel => channel.channel_id));
  if (metadata.channelIds.some(channelId => !authorized.has(channelId))) {
    throw new Error('A selected YouTube channel is not connected');
  }

  const now = Date.now();
  const created = [];
  for (const channelId of metadata.channelIds) {
    const jobId = randomToken(18);
    await db.prepare(
      `INSERT OR IGNORE INTO publishing_jobs
       (id, owner_subject, channel_id, source_key, fingerprint, title, description,
        tags_json, visibility, publish_at, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)`,
    ).bind(
      jobId,
      owner,
      channelId,
      upload.object_key,
      metadata.fingerprint,
      metadata.title,
      metadata.description,
      JSON.stringify(metadata.tags),
      metadata.visibility,
      metadata.publishAt,
      now,
      now,
    ).run();
    const job = await db.prepare(
      `SELECT id, status, youtube_video_id FROM publishing_jobs
       WHERE owner_subject = ? AND channel_id = ? AND fingerprint = ?`,
    ).bind(owner, channelId, metadata.fingerprint).first();
    if (job.status === 'queued') {
      await env.JOBS.send({ jobId: job.id });
    }
    created.push({ id: job.id, channelId, status: job.status, videoId: job.youtube_video_id });
  }
  return json({ jobs: created }, 202);
}

async function getPublishingHistory(env, owner) {
  const { results = [] } = await requireDatabase(env).prepare(
    `SELECT j.id, j.channel_id, c.title AS channel_title, j.title, j.visibility,
            j.publish_at, j.status, j.progress, j.youtube_video_id, j.error,
            j.created_at, j.updated_at
     FROM publishing_jobs j
     LEFT JOIN youtube_channels c
       ON c.owner_subject = j.owner_subject AND c.channel_id = j.channel_id
     WHERE j.owner_subject = ?
     ORDER BY j.created_at DESC LIMIT 100`,
  ).bind(owner).all();
  return json({ jobs: results });
}

async function retryPublishingJob(env, owner, jobId) {
  const db = requireDatabase(env);
  const job = await db.prepare(
    `SELECT id, status FROM publishing_jobs
     WHERE id = ? AND owner_subject = ?`,
  ).bind(jobId, owner).first();
  if (!job) return json({ error: 'Publishing job not found' }, 404);
  if (job.status !== 'failed') return json({ error: 'Only failed jobs can be retried' }, 409);
  await db.prepare(
    `UPDATE publishing_jobs SET status = 'queued', progress = 0, error = NULL,
      upload_session_url = NULL, upload_offset = 0, updated_at = ?
     WHERE id = ? AND owner_subject = ? AND status = 'failed'`,
  ).bind(Date.now(), jobId, owner).run();
  await env.JOBS.send({ jobId });
  return json({ id: jobId, status: 'queued' }, 202);
}

async function refreshGoogleToken(channel, owner, env) {
  requireOAuthConfig(env);
  const refreshToken = await decryptToken(channel, owner, env);
  const response = await fetch(GOOGLE_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      refresh_token: refreshToken,
      grant_type: 'refresh_token',
    }),
  });
  if (!response.ok) throw new Error('Google access token refresh failed');
  const result = await response.json();
  if (typeof result.access_token !== 'string') throw new Error('Google access token missing');
  return result.access_token;
}

async function googleAuthorizedFetch(url, options, channel, owner, env, accessToken) {
  const headers = new Headers(options.headers);
  headers.set('Authorization', `Bearer ${accessToken}`);
  let response = await fetch(url, { ...options, headers });
  if (response.status === 401) {
    accessToken = await refreshGoogleToken(channel, owner, env);
    headers.set('Authorization', `Bearer ${accessToken}`);
    response = await fetch(url, { ...options, headers });
  }
  return { response, accessToken };
}

async function verifyYouTubeChannel(accessToken, channelId) {
  const url = new URL(YOUTUBE_CHANNELS_URL);
  url.search = new URLSearchParams({ part: 'id', mine: 'true', maxResults: '50' });
  let pageToken;
  do {
    if (pageToken) url.searchParams.set('pageToken', pageToken);
    const response = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } });
    if (!response.ok) throw new Error('Unable to verify authorized YouTube channel');
    const data = await response.json();
    if ((data.items || []).some(channel => channel.id === channelId)) return;
    pageToken = data.nextPageToken;
  } while (pageToken);
  throw new Error('Authorized Google account does not own the selected YouTube channel');
}

async function startResumableUpload(job, accessToken, source, env) {
  const url = new URL(YOUTUBE_UPLOADS_URL);
  url.search = new URLSearchParams({ uploadType: 'resumable', part: 'snippet,status' });
  const scheduled = Boolean(job.publish_at);
  const response = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json; charset=UTF-8',
      'X-Upload-Content-Length': String(source.size),
      'X-Upload-Content-Type': source.httpMetadata?.contentType || 'video/mp4',
    },
    body: JSON.stringify({
      snippet: {
        title: job.title,
        description: job.description,
        tags: JSON.parse(job.tags_json),
      },
      status: {
        privacyStatus: scheduled ? 'private' : job.visibility,
        ...(scheduled ? { publishAt: job.publish_at } : {}),
      },
    }),
  });
  if (!response.ok || !response.headers.get('Location')) {
    throw new Error('Could not start YouTube resumable upload');
  }
  await requireDatabase(env).prepare(
    `UPDATE publishing_jobs SET upload_session_url = ?, status = 'uploading',
      updated_at = ? WHERE id = ?`,
  ).bind(response.headers.get('Location'), Date.now(), job.id).run();
  return response.headers.get('Location');
}

async function updateUploadProgress(env, jobId, offset, total) {
  await requireDatabase(env).prepare(
    `UPDATE publishing_jobs SET upload_offset = ?, progress = ?, status = 'uploading',
      updated_at = ? WHERE id = ?`,
  ).bind(offset, Math.min(99, Math.floor(offset / total * 100)), Date.now(), jobId).run();
}

async function publishQueueJob(env, jobId) {
  const db = requireDatabase(env);
  const job = await db.prepare(
    `SELECT * FROM publishing_jobs WHERE id = ?`,
  ).bind(jobId).first();
  if (!job || job.status === 'completed') return;
  const channel = await db.prepare(
    `SELECT channel_id, token_ciphertext, token_iv FROM youtube_channels
     WHERE owner_subject = ? AND channel_id = ?`,
  ).bind(job.owner_subject, job.channel_id).first();
  if (!channel) throw new Error('YouTube channel is no longer connected');
  const source = await env.SOURCE.head(job.source_key);
  if (!source) throw new Error('Uploaded video source not found');
  let accessToken = await refreshGoogleToken(channel, job.owner_subject, env);
  await verifyYouTubeChannel(accessToken, job.channel_id);
  let sessionUrl = job.upload_session_url ||
    await startResumableUpload(job, accessToken, source, env);
  const probeResult = await googleAuthorizedFetch(sessionUrl, {
    method: 'PUT',
    headers: { 'Content-Range': `bytes */${source.size}` },
  }, channel, job.owner_subject, env, accessToken);
  const probe = probeResult.response;
  accessToken = probeResult.accessToken;
  if (probe.status === 200 || probe.status === 201) {
    const result = await probe.json();
    await db.prepare(
      `UPDATE publishing_jobs SET status = 'completed', progress = 100,
        youtube_video_id = ?, error = NULL, updated_at = ? WHERE id = ?`,
    ).bind(result.id, Date.now(), job.id).run();
    return;
  }
  if (probe.status !== 308) throw new Error(`YouTube upload session check failed (${probe.status})`);
  const priorRange = probe.headers.get('Range');
  const offset = priorRange ? Number(priorRange.match(/-(\d+)$/)?.[1]) + 1 : 0;
  if (!Number.isSafeInteger(offset) || offset > source.size) {
    throw new Error('Invalid YouTube upload offset');
  }
  const length = Math.min(UPLOAD_CHUNK_SIZE, source.size - offset);
  const range = await env.SOURCE.get(job.source_key, { range: { offset, length } });
  if (!range || range.size !== length) throw new Error('Unable to read video upload chunk');
  const chunk = await range.arrayBuffer();
  const end = offset + length - 1;
  const upload = await googleAuthorizedFetch(sessionUrl, {
    method: 'PUT',
    headers: {
      'Content-Length': String(length),
      'Content-Range': `bytes ${offset}-${end}/${source.size}`,
    },
    body: chunk,
  }, channel, job.owner_subject, env, accessToken);
  const response = upload.response;
  if (response.status === 200 || response.status === 201) {
    const result = await response.json();
    await db.prepare(
      `UPDATE publishing_jobs SET status = 'completed', progress = 100,
        youtube_video_id = ?, error = NULL, updated_at = ? WHERE id = ?`,
    ).bind(result.id, Date.now(), job.id).run();
    return;
  }
  if (response.status !== 308) throw new Error(`YouTube upload failed (${response.status})`);
  const receivedRange = response.headers.get('Range');
  const nextOffset = receivedRange ? Number(receivedRange.match(/-(\d+)$/)?.[1]) + 1 : end + 1;
  if (!Number.isSafeInteger(nextOffset) || nextOffset <= offset || nextOffset > source.size) {
    throw new Error('Invalid YouTube upload offset');
  }
  await updateUploadProgress(env, job.id, nextOffset, source.size);
  await env.JOBS.send({ jobId });
}

async function processQueue(batch, env) {
  for (const message of batch.messages) {
    const { jobId } = message.body || {};
    if (typeof jobId !== 'string') {
      message.ack();
      continue;
    }
    try {
      await publishQueueJob(env, jobId);
      message.ack();
    } catch (error) {
      const attempts = message.attempts || 1;
      await requireDatabase(env).prepare(
        `UPDATE publishing_jobs SET attempts = ?, error = ?, updated_at = ?,
          status = CASE WHEN ? >= 5 THEN 'failed' ELSE 'queued' END
         WHERE id = ? AND status != 'completed'`,
      ).bind(attempts, error.message.slice(0, 500), Date.now(), attempts, jobId).run();
      if (attempts >= 5) message.ack();
      else message.retry({ delaySeconds: Math.min(300, attempts * 30) });
    }
  }
}

async function handlePublishing(request, env, url, owner) {
  try {
    if (url.pathname === '/api/publishing/uploads' && request.method === 'POST') {
      return await createSourceUpload(request, env, owner);
    }
    const partMatch = url.pathname.match(/^\/api\/publishing\/uploads\/([\w-]+)\/parts\/(\d+)$/);
    if (partMatch && request.method === 'PUT') {
      return await uploadSourcePart(request, env, owner, partMatch[1], Number(partMatch[2]));
    }
    const completeMatch = url.pathname.match(/^\/api\/publishing\/uploads\/([\w-]+)\/complete$/);
    if (completeMatch && request.method === 'POST') {
      return await completeSourceUpload(request, env, owner, completeMatch[1]);
    }
    if (url.pathname === '/api/publishing/jobs' && request.method === 'GET') {
      return await getPublishingHistory(env, owner);
    }
    const retryMatch = url.pathname.match(/^\/api\/publishing\/jobs\/([\w-]+)\/retry$/);
    if (retryMatch && request.method === 'POST') {
      return await retryPublishingJob(env, owner, retryMatch[1]);
    }
    return null;
  } catch (error) {
    const status = error.message === 'Source storage not configured' ? 503 : 400;
    return json({ error: error.message || 'Publishing request failed' }, status);
  }
}

function redirectToDashboard(url, result) {
  const destination = new URL('/', url.origin);
  destination.searchParams.set('oauth', result);
  destination.hash = 'channels';
  return Response.redirect(destination, 303);
}

async function startGoogleOAuth(request, env, claims) {
  requireOAuthConfig(env);
  const db = requireDatabase(env);
  const state = randomToken();
  const expiresAt = Date.now() + 10 * 60 * 1000;
  await db.prepare('DELETE FROM oauth_states WHERE expires_at <= ?').bind(Date.now()).run();
  await db.prepare(
    'INSERT INTO oauth_states (state, owner_subject, expires_at) VALUES (?, ?, ?)',
  ).bind(state, claims.sub, expiresAt).run();

  const callback = new URL('/oauth/google/callback', new URL(request.url).origin);
  const authorization = new URL(GOOGLE_AUTH_URL);
  authorization.search = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    redirect_uri: callback.toString(),
    response_type: 'code',
    scope: GOOGLE_SCOPES,
    access_type: 'offline',
    prompt: 'consent',
    include_granted_scopes: 'true',
    state,
  }).toString();
  return Response.redirect(authorization, 302);
}

async function exchangeCode(code, request, env) {
  const redirectUri = new URL('/oauth/google/callback', new URL(request.url).origin);
  const response = await fetch(GOOGLE_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      redirect_uri: redirectUri.toString(),
      grant_type: 'authorization_code',
    }),
  });
  if (!response.ok) throw new Error('Google token exchange failed');
  return response.json();
}

async function discoverChannels(accessToken) {
  const channels = [];
  let pageToken;
  do {
    const url = new URL(YOUTUBE_CHANNELS_URL);
    url.search = new URLSearchParams({
      part: 'snippet',
      mine: 'true',
      maxResults: '50',
      ...(pageToken ? { pageToken } : {}),
    }).toString();
    const response = await fetch(url, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!response.ok) throw new Error('YouTube channel discovery failed');
    const data = await response.json();
    channels.push(...(data.items || []).map(({ id, snippet = {} }) => ({
      id,
      title: snippet.title || 'YouTube channel',
      thumbnailUrl: snippet.thumbnails?.default?.url || null,
    })).filter(channel => typeof channel.id === 'string' && channel.id));
    pageToken = data.nextPageToken;
  } while (pageToken);
  return channels;
}

async function saveChannels(db, channels, refreshToken, owner, env) {
  const statements = [];
  for (const channel of channels) {
    let channelRefreshToken = refreshToken;
    if (!channelRefreshToken) {
      const existing = await db.prepare(
        `SELECT channel_id, token_ciphertext, token_iv
         FROM youtube_channels WHERE owner_subject = ? AND channel_id = ?`,
      ).bind(owner, channel.id).first();
      if (!existing) throw new Error('Google did not return a refresh token');
      channelRefreshToken = await decryptToken(existing, owner, env);
    }
    const encrypted = await encryptToken(channelRefreshToken, owner, channel.id, env);
    statements.push(db.prepare(
      `INSERT INTO youtube_channels
        (owner_subject, channel_id, title, thumbnail_url, token_ciphertext, token_iv, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(owner_subject, channel_id) DO UPDATE SET
         title = excluded.title,
         thumbnail_url = excluded.thumbnail_url,
         token_ciphertext = excluded.token_ciphertext,
         token_iv = excluded.token_iv,
         updated_at = excluded.updated_at`,
    ).bind(
      owner,
      channel.id,
      channel.title,
      channel.thumbnailUrl,
      encrypted.ciphertext,
      encrypted.iv,
      Date.now(),
    ));
  }
  if (statements.length) await db.batch(statements);
}

async function finishGoogleOAuth(request, env, claims) {
  const url = new URL(request.url);
  const db = requireDatabase(env);
  const state = url.searchParams.get('state');
  if (!state || !/^[A-Za-z0-9_-]{40,100}$/.test(state)) {
    return redirectToDashboard(url, 'error');
  }
  const savedState = await db.prepare(
    'SELECT owner_subject, expires_at FROM oauth_states WHERE state = ?',
  ).bind(state).first();
  await db.prepare('DELETE FROM oauth_states WHERE state = ?').bind(state).run();
  if (
    !savedState ||
    savedState.owner_subject !== claims.sub ||
    savedState.expires_at <= Date.now()
  ) {
    return redirectToDashboard(url, 'error');
  }
  if (url.searchParams.has('error')) return redirectToDashboard(url, 'cancelled');

  requireOAuthConfig(env);
  const code = url.searchParams.get('code');
  if (!code) return redirectToDashboard(url, 'error');
  const tokenResponse = await exchangeCode(code, request, env);
  if (typeof tokenResponse.access_token !== 'string') {
    throw new Error('Google did not return an access token');
  }
  const channels = await discoverChannels(tokenResponse.access_token);
  if (!channels.length) return redirectToDashboard(url, 'no-channels');

  await saveChannels(db, channels, tokenResponse.refresh_token, claims.sub, env);
  return redirectToDashboard(url, 'connected');
}

async function listChannels(env, owner) {
  const { results = [] } = await requireDatabase(env).prepare(
    `SELECT channel_id, title, thumbnail_url, updated_at
     FROM youtube_channels WHERE owner_subject = ? ORDER BY title COLLATE NOCASE`,
  ).bind(owner).all();
  return json({ channels: results });
}

async function disconnectChannel(env, owner, channelId) {
  await requireDatabase(env).prepare(
    'DELETE FROM youtube_channels WHERE owner_subject = ? AND channel_id = ?',
  ).bind(owner, channelId).run();
  return json({ disconnected: true });
}

async function handleOAuth(request, env, url, claims) {
  try {
    if (url.pathname === '/oauth/google' && request.method === 'GET') {
      return await startGoogleOAuth(request, env, claims);
    }
    if (url.pathname === '/oauth/google/callback' && request.method === 'GET') {
      return await finishGoogleOAuth(request, env, claims);
    }
    if (url.pathname === '/api/oauth/channels' && request.method === 'GET') {
      return await listChannels(env, claims.sub);
    }
    const match = url.pathname.match(/^\/api\/oauth\/channels\/([\w-]{1,128})$/);
    if (match && request.method === 'DELETE') {
      return await disconnectChannel(env, claims.sub, match[1]);
    }
    return null;
  } catch (error) {
    if (url.pathname.startsWith('/oauth/')) return redirectToDashboard(url, 'error');
    return json({
      error: error.message === 'Database not configured'
        ? 'Channel storage is not configured'
        : 'Google channel request failed',
    }, error.message === 'Database not configured' ? 503 : 502);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (
      (url.pathname.startsWith('/api/oauth/') ||
        url.pathname.startsWith('/api/publishing/')) &&
      request.method !== 'GET' &&
      request.headers.get('Origin') !== url.origin
    ) {
      return new Response('Forbidden', { status: 403 });
    }
    if (
      url.pathname.startsWith('/oauth/') ||
      url.pathname.startsWith('/api/oauth/') ||
      url.pathname.startsWith('/api/publishing/')
    ) {
      let claims;
      try {
        claims = await accessClaims(request, env);
      } catch {
        return json({ error: 'Unauthorized' }, 401);
      }
      if (url.pathname.startsWith('/api/publishing/')) {
        const response = await handlePublishing(request, env, url, claims.sub);
        if (response) return response;
      }
      const response = await handleOAuth(request, env, url, claims);
      if (response) return response;
    }

    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);
    if (!env.BACKEND_URL || !env.BACKEND_API_KEY) {
      return json({ error: 'Backend not configured' }, 503);
    }
    const path = url.pathname.slice(4);
    if (!(/^\/v1\/jobs(?:\/[a-f0-9-]{36})?$/.test(path) || path === '/health')) {
      return new Response('Not found', { status: 404 });
    }
    if (
      !['GET', 'POST'].includes(request.method) ||
      (request.method === 'POST' && path !== '/v1/jobs')
    ) {
      return new Response('Method not allowed', { status: 405 });
    }
    try {
      await accessClaims(request, env);
    } catch {
      return json({ error: 'Unauthorized' }, 401);
    }
    if (request.method === 'POST' && request.headers.get('Origin') !== url.origin) {
      return new Response('Forbidden', { status: 403 });
    }
    const headers = {
      'X-API-Key': env.BACKEND_API_KEY,
      'Content-Type': 'application/json',
    };
    const response = await fetch(
      `${env.BACKEND_URL.replace(/\/$/, '')}${path}`,
      {
        method: request.method,
        headers,
        body: request.method === 'POST' ? await request.text() : undefined,
        redirect: 'manual',
      },
    );
    return new Response(response.body, {
      status: response.status,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
    });
  },
  async queue(batch, env) {
    await processQueue(batch, env);
  },
};
