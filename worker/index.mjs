const SESSION_TTL_SECONDS = 24 * 60 * 60;
const MAX_BODY_BYTES = 32 * 1024;
const MAX_MESSAGES = 30;
const MAX_MESSAGE_LENGTH = 8000;
const OPENAI_API = 'https://api.openai.com/v1';

function json(data, status, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers }
  });
}

function allowedOrigins(env) {
  return (env.ALLOWED_ORIGINS || 'https://localhost,capacitor://localhost')
    .split(',')
    .map(origin => origin.trim())
    .filter(Boolean);
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin');
  if (!origin || !allowedOrigins(env).includes(origin)) return {};
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin'
  };
}

function base64url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/g, '');
}

function decodeBase64url(value) {
  const normalized = value.replaceAll('-', '+').replaceAll('_', '/');
  const binary = atob(normalized + '='.repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function decodeSecret(value) {
  if (!value) throw new Error('Worker secrets are not configured.');
  const bytes = decodeBase64url(value);
  if (bytes.length !== 32) throw new Error('Worker secret must contain 32 random bytes encoded as base64url.');
  return bytes;
}

async function signSession(payload, env) {
  const key = await crypto.subtle.importKey('raw', decodeSecret(env.SESSION_SIGNING_KEY), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const body = base64url(new TextEncoder().encode(JSON.stringify(payload)));
  const signature = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body));
  return `${body}.${base64url(new Uint8Array(signature))}`;
}

async function verifySession(token, env) {
  if (typeof token !== 'string' || token.length > 2048) return null;
  const [body, signature, extra] = token.split('.');
  if (!body || !signature || extra) return null;
  try {
    const key = await crypto.subtle.importKey('raw', decodeSecret(env.SESSION_SIGNING_KEY), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const valid = await crypto.subtle.verify('HMAC', key, decodeBase64url(signature), new TextEncoder().encode(body));
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(decodeBase64url(body)));
    return typeof payload.id === 'string' && payload.exp > Date.now() / 1000 ? payload : null;
  } catch {
    return null;
  }
}

async function encryptApiKey(apiKey, env) {
  const key = await crypto.subtle.importKey('raw', decodeSecret(env.CREDENTIAL_ENCRYPTION_KEY), 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(apiKey));
  return { iv: base64url(iv), ciphertext: base64url(new Uint8Array(ciphertext)) };
}

async function decryptApiKey(record, env) {
  const key = await crypto.subtle.importKey('raw', decodeSecret(env.CREDENTIAL_ENCRYPTION_KEY), 'AES-GCM', false, ['decrypt']);
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: decodeBase64url(record.iv) },
    key,
    decodeBase64url(record.api_key_ciphertext)
  );
  return new TextDecoder().decode(plaintext);
}

async function parseBody(request) {
  const declaredSize = Number(request.headers.get('Content-Length') || 0);
  if (declaredSize > MAX_BODY_BYTES) throw new Error('Request body is too large.');
  const text = await request.text();
  if (new TextEncoder().encode(text).length > MAX_BODY_BYTES) throw new Error('Request body is too large.');
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('Request body must be valid JSON.');
  }
}

async function getSession(request, env) {
  if (!env.DB) return { error: { status: 503, message: 'Backend storage is not configured.' } };
  const token = request.headers.get('Authorization')?.replace(/^Bearer\s+/i, '');
  const session = await verifySession(token, env);
  if (!session) return { error: { status: 401, message: 'Connection expired. Connect OpenAI again.' } };
  const record = await env.DB.prepare('SELECT id, iv, api_key_ciphertext FROM api_credentials WHERE id = ? AND expires_at > ?')
    .bind(session.id, Math.floor(Date.now() / 1000)).first();
  if (!record) return { error: { status: 401, message: 'Connection expired. Connect OpenAI again.' } };
  return { session, record };
}

async function openAIRequest(apiKey, path, body) {
  return fetch(`${OPENAI_API}${path}`, {
    method: body ? 'POST' : 'GET',
    headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
    ...(body ? { body: JSON.stringify(body) } : {})
  });
}

async function connect(request, env, headers) {
  if (!env.DB || !env.CREDENTIAL_ENCRYPTION_KEY || !env.SESSION_SIGNING_KEY) {
    return json({ error: 'Backend secrets or D1 storage are not configured.' }, 503, headers);
  }
  const body = await parseBody(request);
  const apiKey = typeof body.apiKey === 'string' ? body.apiKey.trim() : '';
  if (apiKey.length < 10 || apiKey.length > 500) {
    return json({ error: 'Enter a valid OpenAI API key.' }, 400, headers);
  }
  const modelsResponse = await openAIRequest(apiKey, '/models');
  if (!modelsResponse.ok) {
    return json({ error: modelsResponse.status === 401 ? 'OpenAI rejected this API key.' : 'Could not verify the OpenAI connection.' },
      modelsResponse.status === 401 ? 401 : 502, headers);
  }

  const encrypted = await encryptApiKey(apiKey, env);
  const id = crypto.randomUUID();
  const now = Math.floor(Date.now() / 1000);
  const exp = now + SESSION_TTL_SECONDS;
  await env.DB.prepare('INSERT INTO api_credentials (id, iv, api_key_ciphertext, created_at, expires_at) VALUES (?, ?, ?, ?, ?)')
    .bind(id, encrypted.iv, encrypted.ciphertext, now, exp).run();
  await env.DB.prepare('DELETE FROM api_credentials WHERE expires_at <= ?').bind(now).run();
  const token = await signSession({ id, exp }, env);
  return json({ connected: true, token, expiresAt: exp }, 200, headers);
}

async function listModels(apiKey) {
  const response = await openAIRequest(apiKey, '/models');
  if (!response.ok) return { response, models: [] };
  const data = await response.json();
  const models = Array.isArray(data.data)
    ? data.data.filter(model => typeof model.id === 'string').map(model => model.id).sort()
    : [];
  return { response, models };
}

function validateMessages(input) {
  if (!Array.isArray(input) || input.length === 0 || input.length > MAX_MESSAGES) return null;
  const messages = [];
  let total = 0;
  for (const item of input) {
    if (!item || !['user', 'assistant'].includes(item.role) || typeof item.content !== 'string') return null;
    const content = item.content.trim();
    if (!content || content.length > MAX_MESSAGE_LENGTH) return null;
    total += content.length;
    if (total > MAX_BODY_BYTES) return null;
    messages.push({ role: item.role, content });
  }
  return messages;
}

function assistantInstructions(mode) {
  if (mode === 'edit') {
    return [
      'You are the Studio Dio project editing assistant. The app is a touch-friendly 2D editor and does not run Luau.',
      'Return one JSON object with exactly the keys "message" (string) and "actions" (array).',
      'Only propose actions supported by the user request. Supported action types:',
      '{"type":"add_part","name":string,"x":number,"y":number,"width":number,"height":number,"color":"#RRGGBB"}',
      '{"type":"update_object","id":string,"fields":{"name"?:string,"x"?:number,"y"?:number,"width"?:number,"height"?:number,"rotation"?:number,"color"?:string}}',
      '{"type":"delete_object","id":string}',
      '{"type":"create_script","name":string,"source":string}',
      '{"type":"rename_project","name":string}',
      'Use only object IDs provided in workspace context. Never claim actions were applied; they require user confirmation in the app.',
      'Do not include code fences or additional properties. Do not invent IDs. Keep action count at 20 or fewer.'
    ].join(' ');
  }
  return 'You are the Studio Dio assistant. Explain Roblox Studio concepts helpfully. Studio Dio is currently a 2D editor: do not claim it has a full 3D game engine, Luau execution, cloud collaboration, or publishing. Do not claim to have changed the project.';
}

async function chat(request, env, headers) {
  const auth = await getSession(request, env);
  if (auth.error) return json({ error: auth.error.message }, auth.error.status, headers);
  const body = await parseBody(request);
  const messages = validateMessages(body.messages);
  if (!messages) return json({ error: 'Messages are missing or invalid.' }, 400, headers);
  const mode = body.mode === 'edit' ? 'edit' : 'chat';
  const model = typeof body.model === 'string' && /^[A-Za-z0-9._:-]{1,100}$/.test(body.model) ? body.model : '';
  if (!model) return json({ error: 'Choose a model from the connected account.' }, 400, headers);
  const projectContext = mode === 'edit' && typeof body.workspace === 'string'
    ? body.workspace.slice(0, 12000)
    : '';
  const instructions = `${assistantInstructions(mode)}${projectContext ? ` Workspace context: ${projectContext}` : ''}`;
  let apiKey;
  try {
    apiKey = await decryptApiKey(auth.record, env);
  } catch {
    return json({ error: 'Could not read the encrypted OpenAI credential.' }, 500, headers);
  }
  const response = await openAIRequest(apiKey, '/responses', {
    model,
    instructions,
    input: messages,
    store: false,
    max_output_tokens: 2048,
    ...(mode === 'edit' ? { text: { format: { type: 'json_object' } } } : {})
  });
  if (!response.ok) {
    return json({ error: response.status === 401 ? 'OpenAI rejected the stored API key. Reconnect it in Settings.' : 'OpenAI could not complete the request.' },
      response.status === 401 ? 401 : 502, headers);
  }
  const result = await response.json();
  const text = result.output_text || (result.output || [])
    .flatMap(item => item.content || [])
    .filter(item => item.type === 'output_text')
    .map(item => item.text)
    .join('\n');
  return json({ text }, 200, headers);
}

async function handle(request, env) {
  const headers = corsHeaders(request, env);
  const origin = request.headers.get('Origin');
  if (origin && !headers['Access-Control-Allow-Origin']) return json({ error: 'Origin is not allowed.' }, 403);
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers });
  const url = new URL(request.url);
  if (url.pathname === '/api/health' && request.method === 'GET') {
    return json({ service: 'Studio Dio AI proxy', configured: Boolean(env.DB && env.CREDENTIAL_ENCRYPTION_KEY && env.SESSION_SIGNING_KEY) }, 200, headers);
  }
  if (url.pathname === '/api/connect' && request.method === 'POST') {
    return connect(request, env, headers).catch(error => {
      console.error('AI connection setup failed:', error.message);
      return json({ error: 'Could not set up the OpenAI connection.' }, 500, headers);
    });
  }
  if (url.pathname === '/api/models' && request.method === 'GET') {
    const auth = await getSession(request, env);
    if (auth.error) return json({ error: auth.error.message }, auth.error.status, headers);
    try {
      const apiKey = await decryptApiKey(auth.record, env);
      const result = await listModels(apiKey);
      if (!result.response.ok) return json({ error: 'Could not load models from OpenAI.' }, 502, headers);
      return json({ models: result.models }, 200, headers);
    } catch {
      return json({ error: 'Could not load models from OpenAI.' }, 502, headers);
    }
  }
  if (url.pathname === '/api/test' && request.method === 'POST') {
    const auth = await getSession(request, env);
    if (auth.error) return json({ error: auth.error.message }, auth.error.status, headers);
    try {
      const apiKey = await decryptApiKey(auth.record, env);
      const result = await listModels(apiKey);
      if (!result.response.ok) return json({ error: 'OpenAI connection test failed.' }, 502, headers);
      return json({ connected: true, modelCount: result.models.length }, 200, headers);
    } catch {
      return json({ error: 'OpenAI connection test failed.' }, 502, headers);
    }
  }
  if (url.pathname === '/api/chat' && request.method === 'POST') {
    return chat(request, env, headers).catch(error => {
      console.error('AI request failed:', error.message);
      return json({ error: 'The AI request could not be completed.' }, 500, headers);
    });
  }
  if (url.pathname === '/api/disconnect' && request.method === 'POST') {
    const auth = await getSession(request, env);
    if (auth.error) return json({ disconnected: true }, 200, headers);
    await env.DB.prepare('DELETE FROM api_credentials WHERE id = ?').bind(auth.session.id).run();
    return json({ disconnected: true }, 200, headers);
  }
  return json({ error: 'Not found.' }, 404, headers);
}

export { assistantInstructions, handle, validateMessages };
export default {
  fetch: handle,
  scheduled(_event, env, ctx) {
    ctx.waitUntil(env.DB.prepare('DELETE FROM api_credentials WHERE expires_at <= ?')
      .bind(Math.floor(Date.now() / 1000)).run());
  }
};
