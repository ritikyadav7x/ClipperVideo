import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import worker from './worker.js';

const originalFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = originalFetch;
});

function base64Url(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

async function createAccessToken() {
  const pair = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  );
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  publicJwk.kid = 'test-key';
  publicJwk.alg = 'RS256';
  publicJwk.use = 'sig';
  const header = base64Url(Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'test-key' })));
  const claims = base64Url(Buffer.from(JSON.stringify({
    iss: 'https://team.cloudflareaccess.com',
    aud: ['test-audience'],
    sub: 'access-user-1',
    exp: Date.now() / 1000 + 300,
  })));
  const data = new TextEncoder().encode(`${header}.${claims}`);
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, data);
  return { token: `${header}.${claims}.${base64Url(signature)}`, publicJwk };
}

class MockD1 {
  states = new Map();
  channels = new Map();
  uploads = new Map();
  jobs = new Map();

  prepare(query) {
    let values = [];
    const normalized = query.replace(/\s+/g, ' ').trim().toLowerCase();
    const statement = {
      bind: (...bound) => {
        values = bound;
        return statement;
      },
      first: async () => {
        if (normalized.startsWith('select owner_subject, expires_at from oauth_states')) {
          return this.states.get(values[0]) || null;
        }
        if (normalized.includes('from publishing_uploads where id = ?')) {
          const upload = this.uploads.get(values[0]);
          return upload?.owner_subject === values[1] ? upload : null;
        }
        if (normalized.startsWith('select id, status, youtube_video_id from publishing_jobs')) {
          return [...this.jobs.values()].find(job =>
            job.owner_subject === values[0] &&
            job.channel_id === values[1] &&
            job.fingerprint === values[2],
          ) || null;
        }
        if (normalized.startsWith('select id, status from publishing_jobs')) {
          const job = this.jobs.get(values[0]);
          return job?.owner_subject === values[1] ? job : null;
        }
        if (normalized.startsWith('select * from publishing_jobs')) {
          return this.jobs.get(values[0]) || null;
        }
        if (normalized.startsWith('select channel_id, token_ciphertext, token_iv')) {
          return [...this.channels.values()].find(row =>
            row.owner_subject === values[0] &&
            (!normalized.includes('and channel_id = ?') || row.channel_id === values[1]),
          ) || null;
        }
        return null;
      },
      all: async () => ({
        results: normalized.includes('from youtube_channels') &&
          normalized.includes('channel_id in')
          ? [...this.channels.values()].filter(row =>
            row.owner_subject === values[0] && values.slice(1).includes(row.channel_id),
          ).map(({ channel_id }) => ({ channel_id }))
          : normalized.includes('from publishing_jobs')
            ? [...this.jobs.values()].filter(job => job.owner_subject === values[0])
              .map(job => ({
                id: job.id,
                channel_id: job.channel_id,
                channel_title: this.channels.get(`${job.owner_subject}:${job.channel_id}`)?.title,
                title: job.title,
                visibility: job.visibility,
                publish_at: job.publish_at,
                status: job.status,
                progress: job.progress,
                youtube_video_id: job.youtube_video_id,
                error: job.error,
                created_at: job.created_at,
                updated_at: job.updated_at,
              }))
            : [...this.channels.values()]
              .filter(row => row.owner_subject === values[0])
              .map(({ channel_id, title, thumbnail_url, updated_at }) => ({
                channel_id,
                title,
                thumbnail_url,
                updated_at,
              })),
      }),
      run: async () => {
        if (normalized.startsWith('insert into oauth_states')) {
          this.states.set(values[0], { owner_subject: values[1], expires_at: values[2] });
        } else if (normalized.startsWith('delete from oauth_states')) {
          this.states.delete(values[0]);
        } else if (normalized.startsWith('insert into publishing_uploads')) {
          this.uploads.set(values[0], {
            id: values[0],
            owner_subject: values[1],
            object_key: values[2],
            multipart_upload_id: values[3],
            file_name: values[4],
            content_type: values[5],
            file_size: values[6],
            fingerprint: values[7],
            status: 'uploading',
            created_at: values[8],
          });
        } else if (normalized.startsWith('update publishing_uploads')) {
          const upload = this.uploads.get(values[0]);
          if (upload) upload.status = 'complete';
        } else if (normalized.startsWith('insert or ignore into publishing_jobs')) {
          const fingerprintKey = `${values[1]}:${values[2]}:${values[4]}`;
          if (![...this.jobs.values()].some(job =>
            `${job.owner_subject}:${job.channel_id}:${job.fingerprint}` === fingerprintKey,
          )) {
            this.jobs.set(values[0], {
              id: values[0], owner_subject: values[1], channel_id: values[2],
              source_key: values[3], fingerprint: values[4], title: values[5],
              description: values[6], tags_json: values[7], visibility: values[8],
              publish_at: values[9], status: 'queued', progress: 0,
              created_at: values[10], updated_at: values[11], attempts: 0,
            });
          }
        } else if (normalized.startsWith('update publishing_jobs')) {
          if (normalized.includes("set status = 'completed'")) {
            const job = this.jobs.get(values[2]);
            if (job) Object.assign(job, {
              status: 'completed', progress: 100, youtube_video_id: values[0],
              error: null, updated_at: values[1],
            });
          } else if (normalized.includes('set upload_session_url')) {
            const job = this.jobs.get(values[2]);
            if (job) Object.assign(job, {
              upload_session_url: values[0], status: 'uploading', updated_at: values[1],
            });
          } else if (normalized.includes('set upload_offset')) {
            const job = this.jobs.get(values[3]);
            if (job) Object.assign(job, {
              upload_offset: values[0], progress: values[1], status: 'uploading',
              updated_at: values[2],
            });
          } else if (normalized.includes('set attempts')) {
            const job = this.jobs.get(values[4]);
            if (job) Object.assign(job, {
              attempts: values[0], error: values[1], updated_at: values[2],
              status: values[3] >= 5 ? 'failed' : 'queued',
            });
          } else if (normalized.includes("set status = 'queued'")) {
            const job = this.jobs.get(values[1]);
            if (job) Object.assign(job, {
              status: 'queued', progress: 0, error: null,
              upload_session_url: null, upload_offset: 0, updated_at: values[0],
            });
          }
        } else if (normalized.startsWith('insert into youtube_channels')) {
          const row = {
            owner_subject: values[0],
            channel_id: values[1],
            title: values[2],
            thumbnail_url: values[3],
            token_ciphertext: values[4],
            token_iv: values[5],
            updated_at: values[6],
          };
          this.channels.set(`${row.owner_subject}:${row.channel_id}`, row);
        } else if (normalized.startsWith('delete from youtube_channels')) {
          this.channels.delete(`${values[0]}:${values[1]}`);
        }
        return { success: true };
      },
    };
    return statement;
  }

  async batch(statements) {
    return Promise.all(statements.map(statement => statement.run()));
  }
}

class MockR2 {
  parts = new Map();
  objects = new Map();

  async createMultipartUpload(key) {
    const uploadId = `upload-${key}`;
    this.parts.set(uploadId, new Map());
    return {
      uploadId,
      abort: async () => this.parts.delete(uploadId),
    };
  }

  resumeMultipartUpload(key, uploadId) {
    return {
      uploadPart: async (partNumber, body) => {
        const bytes = new Uint8Array(await new Response(body).arrayBuffer());
        this.parts.get(uploadId).set(partNumber, bytes);
        return { etag: `etag-${partNumber}` };
      },
      complete: async parts => {
        const bytes = Buffer.concat(parts.map(part => Buffer.from(
          this.parts.get(uploadId).get(part.partNumber),
        )));
        this.objects.set(key, bytes);
        this.parts.delete(uploadId);
      },
    };
  }

  async head(key) {
    const bytes = this.objects.get(key);
    if (!bytes) return null;
    return {
      size: bytes.length,
      httpMetadata: { contentType: 'video/mp4' },
    };
  }

  async get(key, options) {
    const bytes = this.objects.get(key);
    if (!bytes) return null;
    const range = options?.range;
    const bodyBytes = range
      ? bytes.subarray(range.offset, range.offset + range.length)
      : bytes;
    return {
      size: bodyBytes.length,
      arrayBuffer: async () => bodyBytes.buffer.slice(
        bodyBytes.byteOffset,
        bodyBytes.byteOffset + bodyBytes.byteLength,
      ),
      body: new ReadableStream({
        start(controller) {
          controller.enqueue(new Uint8Array(bodyBytes));
          controller.close();
        },
      }),
    };
  }
}

async function encryptRefreshToken(refreshToken, owner, channelId, encodedKey) {
  const keyBytes = Buffer.from(encodedKey, 'base64url');
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({
    name: 'AES-GCM',
    iv,
    additionalData: new TextEncoder().encode(`${owner}:${channelId}`),
  }, key, new TextEncoder().encode(refreshToken));
  return {
    token_iv: base64Url(iv),
    token_ciphertext: base64Url(new Uint8Array(ciphertext)),
  };
}

test('Google OAuth discovers, encrypts, lists, and disconnects channels independently', async () => {
  const { token, publicJwk } = await createAccessToken();
  const db = new MockD1();
  const encryptionSecret = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const env = {
    DB: db,
    ACCESS_ISSUER: 'https://team.cloudflareaccess.com',
    ACCESS_AUD: 'test-audience',
    GOOGLE_CLIENT_ID: 'test-client-id',
    GOOGLE_CLIENT_SECRET: 'test-client-secret',
    GOOGLE_TOKEN_ENCRYPTION_KEY: encryptionSecret,
  };
  const refreshToken = 'refresh-token-that-must-not-be-stored-in-plaintext';
  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(input);
    if (url.pathname === '/cdn-cgi/access/certs') {
      return Response.json({ keys: [publicJwk] });
    }
    if (url.href === 'https://oauth2.googleapis.com/token') {
      assert.equal(new URLSearchParams(init.body).get('grant_type'), 'authorization_code');
      return Response.json({ access_token: 'short-lived-access-token', refresh_token: refreshToken });
    }
    if (url.origin === 'https://youtube.googleapis.com') {
      assert.equal(init.headers.Authorization, 'Bearer short-lived-access-token');
      return Response.json({
        items: [
          { id: 'UC_channel_one', snippet: { title: 'Channel One' } },
          {
            id: 'UC_channel_two',
            snippet: {
              title: 'Channel Two',
              thumbnails: { default: { url: 'https://img.example/channel.png' } },
            },
          },
        ],
      });
    }
    throw new Error(`Unexpected fetch: ${url.href}`);
  };

  const accessHeader = {
    'Cf-Access-Jwt-Assertion': token,
    Origin: 'https://clipper.example',
  };
  const start = await worker.fetch(new Request('https://clipper.example/oauth/google', {
    headers: accessHeader,
  }), env);
  assert.equal(start.status, 302);
  const authorization = new URL(start.headers.get('Location'));
  assert.equal(authorization.origin, 'https://accounts.google.com');
  assert.equal(authorization.searchParams.get('access_type'), 'offline');
  assert.equal(authorization.searchParams.get('redirect_uri'),
    'https://clipper.example/oauth/google/callback');
  const state = authorization.searchParams.get('state');
  assert.ok(state);
  assert.equal(db.states.get(state).owner_subject, 'access-user-1');

  const callback = await worker.fetch(new Request(
    `https://clipper.example/oauth/google/callback?state=${state}&code=mock-code`,
    { headers: accessHeader },
  ), env);
  assert.equal(callback.status, 303);
  assert.equal(new URL(callback.headers.get('Location')).searchParams.get('oauth'), 'connected');
  assert.equal(db.channels.size, 2);
  const saved = [...db.channels.values()];
  assert.notEqual(saved[0].token_ciphertext, refreshToken);
  assert.notEqual(saved[1].token_ciphertext, refreshToken);
  assert.notEqual(saved[0].token_iv, saved[1].token_iv);
  assert.equal(db.states.has(state), false);

  const listing = await worker.fetch(new Request('https://clipper.example/api/oauth/channels', {
    headers: accessHeader,
  }), env);
  const listedChannels = (await listing.json()).channels;
  assert.deepEqual(listedChannels.map(channel => channel.title), [
    'Channel One',
    'Channel Two',
  ]);
  assert.equal(JSON.stringify(listedChannels).includes(refreshToken), false);

  const disconnected = await worker.fetch(new Request(
    'https://clipper.example/api/oauth/channels/UC_channel_one',
    { method: 'DELETE', headers: accessHeader },
  ), env);
  assert.equal(disconnected.status, 200);
  assert.equal(db.channels.size, 1);
});

test('Google OAuth routes require a valid Cloudflare Access JWT', async () => {
  const response = await worker.fetch(new Request('https://clipper.example/oauth/google'), {
    DB: new MockD1(),
  });
  assert.equal(response.status, 401);
});

test('multi-channel publishing refreshes tokens, verifies identity, uploads once, and records history', async () => {
  const { token, publicJwk } = await createAccessToken();
  const owner = 'access-user-1';
  const channelIds = ['UC_channel_one', 'UC_channel_two'];
  const firstChunkSize = 8 * 1024 * 1024;
  const sourceBytes = Buffer.concat([Buffer.alloc(firstChunkSize, 7), Buffer.from('clip')]);
  const db = new MockD1();
  const r2 = new MockR2();
  const encryptionKey = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  for (const [index, channelId] of channelIds.entries()) {
    const encrypted = await encryptRefreshToken(
      `refresh-${index}`,
      owner,
      channelId,
      encryptionKey,
    );
    db.channels.set(`${owner}:${channelId}`, {
      owner_subject: owner,
      channel_id: channelId,
      title: `Channel ${index + 1}`,
      ...encrypted,
    });
  }
  const queued = [];
  const env = {
    DB: db,
    SOURCE: r2,
    JOBS: { send: async message => queued.push(message) },
    ACCESS_ISSUER: 'https://team.cloudflareaccess.com',
    ACCESS_AUD: 'test-audience',
    GOOGLE_CLIENT_ID: 'test-client-id',
    GOOGLE_CLIENT_SECRET: 'test-client-secret',
    GOOGLE_TOKEN_ENCRYPTION_KEY: encryptionKey,
  };
  const uploadCalls = [];
  const uploadOffsets = new Map();
  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(input);
    if (url.pathname === '/cdn-cgi/access/certs') {
      return Response.json({ keys: [publicJwk] });
    }
    if (url.href === 'https://oauth2.googleapis.com/token') {
      const body = new URLSearchParams(init.body);
      assert.equal(body.get('grant_type'), 'refresh_token');
      return Response.json({
        access_token: body.get('refresh_token') === 'refresh-0'
          ? 'fresh-access-token-0'
          : 'fresh-access-token-1',
      });
    }
    if (url.origin === 'https://youtube.googleapis.com') {
      const channelIndex = init.headers.Authorization.endsWith('-0') ? 0 : 1;
      return Response.json({ items: [{ id: channelIds[channelIndex] }] });
    }
    if (url.href.startsWith('https://www.googleapis.com/upload/youtube/v3/videos?')) {
      const metadata = JSON.parse(init.body);
      uploadCalls.push({ metadata, accessToken: init.headers.Authorization });
      assert.equal(metadata.status.privacyStatus, 'private');
      assert.ok(metadata.status.publishAt);
      assert.deepEqual(metadata.snippet.tags, ['news', 'clips']);
      const sessionId = String(uploadCalls.length);
      uploadOffsets.set(sessionId, 0);
      return new Response(null, {
        status: 200,
        headers: { Location: `https://upload.example/session-${sessionId}` },
      });
    }
    if (url.href.startsWith('https://upload.example/session-')) {
      const sessionId = url.pathname.split('-').at(-1);
      const requestHeaders = new Headers(init.headers);
      assert.ok(requestHeaders.get('Authorization').startsWith('Bearer fresh-access-token-'));
      if (requestHeaders.get('Content-Range').startsWith('bytes */')) {
        const offset = uploadOffsets.get(sessionId);
        return new Response(null, {
          status: 308,
          headers: offset ? { Range: `bytes=0-${offset - 1}` } : {},
        });
      }
      if (requestHeaders.get('Content-Range') === `bytes 0-${firstChunkSize - 1}/${sourceBytes.length}`) {
        assert.equal(Buffer.from(init.body).length, firstChunkSize);
        uploadOffsets.set(sessionId, firstChunkSize);
        return new Response(null, {
          status: 308,
          headers: { Range: `bytes=0-${firstChunkSize - 1}` },
        });
      }
      assert.equal(requestHeaders.get('Content-Range'),
        `bytes ${firstChunkSize}-${sourceBytes.length - 1}/${sourceBytes.length}`);
      assert.equal(Buffer.from(init.body).toString(), 'clip');
      return Response.json({ id: `video-${uploadCalls.length}` }, { status: 201 });
    }
    throw new Error(`Unexpected fetch: ${url.href}`);
  };

  const headers = {
    'Cf-Access-Jwt-Assertion': token,
    Origin: 'https://clipper.example',
  };
  const started = await worker.fetch(new Request('https://clipper.example/api/publishing/uploads', {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      fileName: 'clip.mp4',
      contentType: 'video/mp4',
      fileSize: sourceBytes.length,
      fingerprint: 'sha256-file-fingerprint',
    }),
  }), env);
  assert.equal(started.status, 200);
  const { uploadId } = await started.json();
  const part = await worker.fetch(new Request(
    `https://clipper.example/api/publishing/uploads/${uploadId}/parts/1`,
    { method: 'PUT', headers, body: sourceBytes.subarray(0, firstChunkSize) },
  ), env);
  assert.equal(part.status, 200);
  const firstPart = await part.json();
  const finalPart = await worker.fetch(new Request(
    `https://clipper.example/api/publishing/uploads/${uploadId}/parts/2`,
    { method: 'PUT', headers, body: sourceBytes.subarray(firstChunkSize) },
  ), env);
  assert.equal(finalPart.status, 200);
  const secondPart = await finalPart.json();
  const publishing = {
    parts: [firstPart, secondPart],
    fingerprint: 'sha256-file-fingerprint',
    title: 'A new clip',
    description: 'Description',
    tags: ['news', 'clips'],
    visibility: 'public',
    publishAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    channelIds,
  };
  const complete = await worker.fetch(new Request(
    `https://clipper.example/api/publishing/uploads/${uploadId}/complete`,
    {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify(publishing),
    },
  ), env);
  assert.equal(complete.status, 202);
  const result = await complete.json();
  assert.equal(result.jobs.length, 2);
  assert.equal(queued.length, 2);
  assert.equal([...db.jobs.values()][0].visibility, 'private');

  const messages = queued.map(message => ({
    body: message,
    attempts: 1,
    ack() { this.acked = true; },
    retry() { this.retried = true; },
  }));
  await worker.queue({ messages }, env);
  assert.ok(messages.every(message => message.acked), JSON.stringify([...db.jobs.values()]));
  assert.equal(queued.length, 4);
  assert.ok([...db.jobs.values()].every(job => job.status === 'uploading' && job.progress > 0));
  const continuationMessages = queued.slice(2).map(message => ({
    body: message,
    attempts: 1,
    ack() { this.acked = true; },
    retry() { this.retried = true; },
  }));
  await worker.queue({ messages: continuationMessages }, env);
  assert.ok(continuationMessages.every(message => message.acked));
  assert.equal(uploadCalls.length, 2);
  assert.deepEqual(uploadCalls.map(call => call.accessToken), [
    'Bearer fresh-access-token-0',
    'Bearer fresh-access-token-1',
  ]);
  assert.ok(uploadCalls.every(call =>
    call.metadata.status.publishAt === publishing.publishAt,
  ));
  assert.ok([...db.jobs.values()].every(job => job.status === 'completed' && job.progress === 100));

  const repeated = await worker.fetch(new Request(
    `https://clipper.example/api/publishing/uploads/${uploadId}/complete`,
    {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify(publishing),
    },
  ), env);
  const repeatedBody = await repeated.json();
  assert.equal(repeated.status, 202, JSON.stringify(repeatedBody));
  assert.equal(repeatedBody.jobs.length, 2);
  assert.equal(queued.length, 4);

  const history = await worker.fetch(new Request(
    'https://clipper.example/api/publishing/jobs',
    { headers },
  ), env);
  const { jobs } = await history.json();
  assert.equal(jobs.length, 2);
  assert.ok(jobs.every(job => job.status === 'completed'));

  const failedJob = [...db.jobs.values()][0];
  failedJob.status = 'failed';
  const retry = await worker.fetch(new Request(
    `https://clipper.example/api/publishing/jobs/${failedJob.id}/retry`,
    { method: 'POST', headers },
  ), env);
  assert.equal(retry.status, 202);
  assert.equal((await retry.json()).status, 'queued');
  assert.equal(queued.length, 5);
});
