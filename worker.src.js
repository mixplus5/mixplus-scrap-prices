// MixPlus+ scrap prices - Cloudflare Worker (public page + password-protected admin + image upload)
// Storage: KV binding SCRAP
//   prices          -> the whole price document served to the public page
//   auth            -> {salt, hash, secret, iter, createdAt}  (password is stored as a PBKDF2 hash only)
//   img:<id>.<ext>  -> uploaded image bytes (metadata.ct = content type)

const INDEX_HTML = `__INDEX_HTML__`;
const ADMIN_HTML = `__ADMIN_HTML__`;
const DEFAULT_PRICES = __DEFAULT_PRICES__;

const COOKIE_NAME = 'mp_sess';
const SESSION_DAYS = 30;
const ITER = 120000;
const MAX_IMAGE_BYTES = 5 * 1024 * 1024;

const enc = new TextEncoder();

function json(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...extraHeaders,
    },
  });
}

function page(body, status = 200) {
  return new Response(body, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-cache',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'SAMEORIGIN',
      'referrer-policy': 'no-referrer',
    },
  });
}

function toB64(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function fromB64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toHex(buf) {
  return Array.from(new Uint8Array(buf)).map((x) => x.toString(16).padStart(2, '0')).join('');
}

function randomB64(n) {
  return toB64(crypto.getRandomValues(new Uint8Array(n)));
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function deriveHash(password, saltB64, iter) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: fromB64(saltB64), iterations: iter, hash: 'SHA-256' },
    key,
    256
  );
  return toB64(bits);
}

async function sign(secretB64, msg) {
  const key = await crypto.subtle.importKey('raw', fromB64(secretB64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(msg));
  return toHex(sig);
}

function getCookie(request, name) {
  const raw = request.headers.get('cookie') || '';
  for (const part of raw.split(';')) {
    const trimmed = part.trim();
    const i = trimmed.indexOf('=');
    if (i > 0 && trimmed.slice(0, i) === name) return trimmed.slice(i + 1);
  }
  return null;
}

function sessionCookie(token) {
  return `${COOKIE_NAME}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`;
}

function clearCookie() {
  return `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}

async function readAuth(env) {
  const raw = await env.SCRAP.get('auth');
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch (e) {
    return null;
  }
}

async function isAuthed(env, request) {
  const auth = await readAuth(env);
  if (!auth || !auth.secret) return false;
  const token = getCookie(request, COOKIE_NAME);
  if (!token) return false;
  const dot = token.lastIndexOf('.');
  if (dot < 1) return false;
  const exp = token.slice(0, dot);
  const mac = token.slice(dot + 1);
  const expMs = Number(exp);
  if (!Number.isFinite(expMs) || expMs < Date.now()) return false;
  const want = await sign(auth.secret, exp);
  return safeEqual(mac, want);
}

async function makeSession(auth) {
  const exp = String(Date.now() + SESSION_DAYS * 86400000);
  const mac = await sign(auth.secret, exp);
  return `${exp}.${mac}`;
}

async function readBody(request) {
  const ct = request.headers.get('content-type') || '';
  if (ct.includes('application/json')) {
    try {
      return await request.json();
    } catch (e) {
      return null;
    }
  }
  return null;
}

function cairoToday() {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Africa/Cairo',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(new Date());
}

function numOrNull(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) return null;
  return Math.round(n * 100) / 100;
}

function str(v, max) {
  if (v === null || v === undefined) return '';
  return String(v).slice(0, max || 300);
}

function cleanDoc(body) {
  const doc = JSON.parse(JSON.stringify(DEFAULT_PRICES));
  if (body && typeof body === 'object') {
    const s = body.settings || {};
    doc.brand = str(s.brand, 60) || doc.brand;
    doc.headline = str(s.headline, 120) || doc.headline;
    doc.subline = str(s.subline, 160) || doc.subline;
    doc.noticeLine = str(s.noticeLine, 300) || doc.noticeLine;
    doc.quantityLine = str(s.quantityLine, 300) || doc.quantityLine;
    doc.footerNote = str(s.footerNote, 500) || doc.footerNote;
    doc.address = str(s.address, 200);
    doc.hours = str(s.hours, 200);
    const q = numOrNull(s.minQtyKg);
    doc.minQtyKg = q === null ? doc.minQtyKg : q;
    if (Array.isArray(body.groups)) {
      doc.groups = body.groups.slice(0, 12).map((g) => ({
        title: str(g.title, 60),
        icon: str(g.icon, 8),
        items: (Array.isArray(g.items) ? g.items : []).slice(0, 40).map((it) => {
          const min = numOrNull(it.priceMin);
          const max = numOrNull(it.priceMax);
          let a = min;
          let b = max;
          if (a !== null && b === null) b = a;
          if (b !== null && a === null) a = b;
          if (a !== null && b !== null && a > b) {
            const t = a;
            a = b;
            b = t;
          }
          return {
            name: str(it.name, 80),
            sub: str(it.sub, 160),
            condition: str(it.condition, 200),
            priceMin: a,
            priceMax: b,
            image: typeof it.image === 'string' && it.image.startsWith('/img/') ? str(it.image, 120) : null,
          };
        }),
      }));
    }
  }
  doc.updatedAt = cairoToday();
  return doc;
}

// crude in-isolate throttle for the login endpoint
const attempts = new Map();

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method.toUpperCase();

    try {
      if (method === 'GET' && (path === '/' || path === '/index.html')) return page(INDEX_HTML);

      if (method === 'GET' && (path === '/admin' || path === '/admin.html')) return page(ADMIN_HTML);

      if (method === 'GET' && path === '/api/prices') {
        const raw = await env.SCRAP.get('prices');
        let doc = DEFAULT_PRICES;
        if (raw) {
          try {
            doc = JSON.parse(raw);
          } catch (e) {
            doc = DEFAULT_PRICES;
          }
        }
        return new Response(JSON.stringify(doc), {
          headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'public, max-age=30' },
        });
      }

      if (method === 'GET' && path === '/api/admin/session') {
        const auth = await readAuth(env);
        return json({ hasPassword: !!auth, authed: auth ? await isAuthed(env, request) : false });
      }

      if (method === 'POST' && path === '/api/admin/setup') {
        const existing = await readAuth(env);
        if (existing) return json({ error: 'already_set' }, 409);
        const body = await readBody(request);
        const password = body && typeof body.password === 'string' ? body.password : '';
        if (password.length < 6) return json({ error: 'weak_password' }, 400);
        const salt = randomB64(16);
        const auth = {
          salt,
          hash: await deriveHash(password, salt, ITER),
          secret: randomB64(32),
          iter: ITER,
          createdAt: new Date().toISOString(),
        };
        await env.SCRAP.put('auth', JSON.stringify(auth));
        const token = await makeSession(auth);
        return json({ ok: true }, 200, { 'set-cookie': sessionCookie(token) });
      }

      if (method === 'POST' && path === '/api/admin/login') {
        const ip = request.headers.get('cf-connecting-ip') || 'unknown';
        const now = Date.now();
        const list = (attempts.get(ip) || []).filter((t) => now - t < 10 * 60 * 1000);
        if (list.length >= 10) return json({ error: 'too_many_attempts' }, 429);
        const auth = await readAuth(env);
        if (!auth) return json({ error: 'not_set_up' }, 409);
        const body = await readBody(request);
        const password = body && typeof body.password === 'string' ? body.password : '';
        const hash = await deriveHash(password, auth.salt, auth.iter || ITER);
        if (!safeEqual(hash, auth.hash)) {
          list.push(now);
          attempts.set(ip, list);
          await new Promise((r) => setTimeout(r, 400));
          return json({ error: 'wrong_password' }, 401);
        }
        attempts.delete(ip);
        const token = await makeSession(auth);
        return json({ ok: true }, 200, { 'set-cookie': sessionCookie(token) });
      }

      if (method === 'POST' && path === '/api/admin/logout') {
        return json({ ok: true }, 200, { 'set-cookie': clearCookie() });
      }

      if (method === 'POST' && path === '/api/admin/save') {
        if (!(await isAuthed(env, request))) return json({ error: 'unauthorized' }, 401);
        const body = await readBody(request);
        if (!body) return json({ error: 'bad_body' }, 400);
        const doc = cleanDoc(body);
        await env.SCRAP.put('prices', JSON.stringify(doc));
        return json({ ok: true, updatedAt: doc.updatedAt });
      }

      if (method === 'POST' && path === '/api/admin/upload') {
        if (!(await isAuthed(env, request))) return json({ error: 'unauthorized' }, 401);
        const ct = (request.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
        const allowed = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif' };
        if (!allowed[ct]) return json({ error: 'bad_type' }, 400);
        const buf = await request.arrayBuffer();
        if (!buf || buf.byteLength === 0) return json({ error: 'empty' }, 400);
        if (buf.byteLength > MAX_IMAGE_BYTES) return json({ error: 'too_big' }, 413);
        const id = toHex(crypto.getRandomValues(new Uint8Array(9))) + '.' + allowed[ct];
        await env.SCRAP.put('img:' + id, buf, { metadata: { ct } });
        return json({ ok: true, url: '/img/' + id });
      }

      if (method === 'POST' && path === '/api/admin/delete-image') {
        if (!(await isAuthed(env, request))) return json({ error: 'unauthorized' }, 401);
        const body = await readBody(request);
        const u = body && typeof body.url === 'string' ? body.url : '';
        if (!u.startsWith('/img/')) return json({ error: 'bad_url' }, 400);
        const id = u.slice(5).replace(/[^a-zA-Z0-9.]/g, '');
        if (id) await env.SCRAP.delete('img:' + id);
        return json({ ok: true });
      }

      if (method === 'GET' && path.startsWith('/img/')) {
        const id = path.slice(5).replace(/[^a-zA-Z0-9.]/g, '');
        if (!id) return new Response('Not found', { status: 404 });
        const obj = await env.SCRAP.getWithMetadata('img:' + id, { type: 'arrayBuffer' });
        if (!obj || !obj.value) return new Response('Not found', { status: 404 });
        const ct = (obj.metadata && obj.metadata.ct) || 'image/jpeg';
        return new Response(obj.value, {
          headers: {
            'content-type': ct,
            'cache-control': 'public, max-age=31536000, immutable',
            'x-content-type-options': 'nosniff',
          },
        });
      }

      if (method === 'GET' && path === '/health') return json({ ok: true });

      return new Response('Not found', { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    } catch (e) {
      return json({ error: 'server_error', message: String((e && e.message) || e) }, 500);
    }
  },
};
