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
        if (normalized.startsWith('select channel_id, token_ciphertext, token_iv')) {
          return [...this.channels.values()].find(row =>
            row.owner_subject === values[0] &&
            (!normalized.includes('and channel_id = ?') || row.channel_id === values[1]),
          ) || null;
        }
        return null;
      },
      all: async () => ({
        results: [...this.channels.values()]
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

  const accessHeader = { 'Cf-Access-Jwt-Assertion': token };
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
