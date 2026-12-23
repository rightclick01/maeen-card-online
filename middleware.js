export const config = {
  runtime: 'nodejs',
};

const COOKIE_NAME = 'maeen_auth';
const LOGIN_PATH = '/__login';
const LOGOUT_PATH = '/__logout';
const SESSION_MAX_AGE = 60 * 60 * 24 * 7;

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Frame-Options': 'SAMEORIGIN',
  'X-Robots-Tag': 'noindex, nofollow',
  'Cache-Control': 'no-store',
};

const encoder = new TextEncoder();

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(message));
  return Array.from(new Uint8Array(signature), (b) => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function sessionToken(password) {
  return hmacHex(password, 'maeen-site-session-v1');
}

function readCookie(request, name) {
  const header = request.headers.get('cookie') || '';
  for (const part of header.split(';')) {
    const [rawKey, ...rest] = part.trim().split('=');
    if (rawKey === name) return decodeURIComponent(rest.join('='));
  }
  return null;
}

function safeNextPath(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//')) return '/';
  if (value.startsWith(LOGIN_PATH) || value.startsWith(LOGOUT_PATH)) return '/';
  return value.slice(0, 2048);
}

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

function htmlResponse(body, status = 200, extraHeaders = {}) {
  return new Response(body, {
    status,
    headers: { 'Content-Type': 'text/html; charset=utf-8', ...SECURITY_HEADERS, ...extraHeaders },
  });
}

function continueRequest() {
  return new Response(null, { headers: { 'x-middleware-next': '1' } });
}

function loginPage({ next = '/', error = '' } = {}) {
  const errorBlock = error
    ? `<p class="error" role="alert">${escapeHtml(error)}</p>`
    : '';
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<meta name="theme-color" content="#07202C">
<title>مَعِينْ | دخول محمي</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Amiri:wght@700&family=Tajawal:wght@400;500;700&display=swap" rel="stylesheet">
<style>
  :root { --dark:#07202C; --petrol:#0B3142; --gold:#D4B982; --gold-dark:#C4A466; --surface:#F2F6F8; }
  * { box-sizing: border-box; margin: 0; }
  body {
    min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px;
    font-family: 'Tajawal', sans-serif; background: var(--dark); color: var(--surface); line-height: 1.5;
  }
  main { width: 100%; max-width: 380px; display: flex; flex-direction: column; gap: 32px; }
  header { display: flex; flex-direction: column; align-items: center; gap: 8px; text-align: center; }
  .logo { font-family: 'Amiri', serif; font-size: 48px; color: var(--gold); line-height: 1.2; }
  .sub { font-size: 14px; letter-spacing: 0.2em; color: rgba(242,246,248,0.6); }
  form {
    display: flex; flex-direction: column; gap: 16px; padding: 28px;
    background: var(--petrol); border: 1px solid rgba(212,185,130,0.25); border-radius: 16px;
  }
  h1 { font-size: 18px; font-weight: 700; }
  p.hint { font-size: 14px; color: rgba(242,246,248,0.7); }
  label { font-size: 14px; font-weight: 500; }
  .field { display: flex; flex-direction: column; gap: 8px; }
  input {
    width: 100%; padding: 12px 14px; font: inherit; font-size: 16px; color: var(--surface);
    background: var(--dark); border: 1px solid rgba(242,246,248,0.2); border-radius: 10px; direction: ltr; text-align: right;
  }
  input:focus { outline: 2px solid var(--gold); outline-offset: 1px; border-color: transparent; }
  button {
    padding: 12px; font: inherit; font-size: 16px; font-weight: 700; color: var(--dark);
    background: var(--gold); border: 0; border-radius: 10px; cursor: pointer;
  }
  button:hover { background: var(--gold-dark); }
  button:focus-visible { outline: 2px solid var(--surface); outline-offset: 2px; }
  .error { font-size: 14px; color: #F4B4A8; }
</style>
</head>
<body>
<main>
  <header>
    <div class="logo" aria-hidden="true">مَعِينْ</div>
    <div class="sub">MA'EEN</div>
  </header>
  <form method="POST" action="${LOGIN_PATH}">
    <h1>هذا الموقع محمي</h1>
    <p class="hint">أدخل كلمة المرور للمتابعة.</p>
    ${errorBlock}
    <input type="hidden" name="next" value="${escapeHtml(next)}">
    <div class="field">
      <label for="password">كلمة المرور</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
    </div>
    <button type="submit">دخول</button>
  </form>
</main>
</body>
</html>`;
}

export default async function middleware(request) {
  const url = new URL(request.url);
  const password = process.env.SITE_PASSWORD;

  if (!password) {
    return htmlResponse(
      '<!DOCTYPE html><html lang="ar" dir="rtl"><meta charset="UTF-8"><title>غير متاح</title><body style="font-family:sans-serif;padding:40px">الموقع غير متاح حالياً: لم يتم إعداد كلمة المرور.</body></html>',
      503,
    );
  }

  const expectedToken = await sessionToken(password);
  const secureFlag = url.protocol === 'https:' ? '; Secure' : '';

  if (url.pathname === LOGOUT_PATH) {
    return new Response(null, {
      status: 303,
      headers: {
        Location: LOGIN_PATH,
        'Set-Cookie': `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}`,
        ...SECURITY_HEADERS,
      },
    });
  }

  if (url.pathname === LOGIN_PATH) {
    if (request.method === 'POST') {
      const form = await request.formData().catch(() => null);
      const submitted = form?.get('password');
      const next = safeNextPath(form?.get('next'));

      if (typeof submitted === 'string' && submitted.length <= 512) {
        const submittedToken = await sessionToken(submitted);
        if (timingSafeEqual(submittedToken, expectedToken)) {
          return new Response(null, {
            status: 303,
            headers: {
              Location: next,
              'Set-Cookie': `${COOKIE_NAME}=${expectedToken}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_MAX_AGE}${secureFlag}`,
              ...SECURITY_HEADERS,
            },
          });
        }
      }

      await new Promise((resolve) => setTimeout(resolve, 600));
      return htmlResponse(loginPage({ next, error: 'كلمة المرور غير صحيحة. حاول مرة أخرى.' }), 401);
    }

    if (timingSafeEqual(readCookie(request, COOKIE_NAME), expectedToken)) {
      return Response.redirect(new URL(safeNextPath(url.searchParams.get('next')), url), 303);
    }
    return htmlResponse(loginPage({ next: safeNextPath(url.searchParams.get('next')) }));
  }

  if (timingSafeEqual(readCookie(request, COOKIE_NAME), expectedToken)) {
    return continueRequest();
  }

  if (request.method === 'GET' || request.method === 'HEAD') {
    const loginUrl = new URL(LOGIN_PATH, url);
    loginUrl.searchParams.set('next', safeNextPath(url.pathname + url.search));
    return Response.redirect(loginUrl, 303);
  }

  return new Response('Unauthorized', { status: 401, headers: SECURITY_HEADERS });
}
