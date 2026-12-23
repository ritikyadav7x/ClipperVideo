const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const YOUTUBE_CHANNELS_URL = 'https://youtube.googleapis.com/youtube/v3/channels';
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
    if (url.pathname.startsWith('/oauth/') || url.pathname.startsWith('/api/oauth/')) {
      let claims;
      try {
        claims = await accessClaims(request, env);
      } catch {
        return json({ error: 'Unauthorized' }, 401);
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
};
