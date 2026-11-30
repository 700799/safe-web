// Verify a Clerk session token server-side. The frontend obtains it with
// `await Clerk.session.getToken()` and sends it as `Authorization: Bearer <jwt>`.
// We verify the RS256 signature against Clerk's JWKS and check issuer + expiry, so a
// forged or expired token is rejected before any scan is triggered.
import { createRemoteJWKSet, jwtVerify } from 'jose';

export class AuthError extends Error {
  constructor(message, status = 401) { super(message); this.status = status; }
}

// One remote JWKS per issuer, cached for the lifetime of the isolate.
const jwksByIssuer = new Map();
function jwksFor(issuer) {
  if (!jwksByIssuer.has(issuer)) {
    jwksByIssuer.set(issuer, createRemoteJWKSet(new URL(issuer.replace(/\/$/, '') + '/.well-known/jwks.json')));
  }
  return jwksByIssuer.get(issuer);
}

function cookie(request, name) {
  const raw = request.headers.get('cookie') || '';
  const m = raw.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? decodeURIComponent(m[1]) : null;
}

export async function verifyClerk(request, env) {
  // Prefer an explicit Bearer token (fetch calls); fall back to Clerk's __session cookie,
  // which the browser sends automatically for same-origin requests like <img> and links.
  const bearer = (request.headers.get('authorization') || '').match(/^Bearer\s+(.+)$/i);
  const token = bearer ? bearer[1] : cookie(request, '__session');
  if (!token) throw new AuthError('Sign in to scan.');
  const issuer = (env.CLERK_ISSUER || '').trim();
  if (!issuer) throw new AuthError('Auth is not configured on the server.', 500);

  let payload;
  try {
    ({ payload } = await jwtVerify(token, jwksFor(issuer), { issuer, clockTolerance: 10 }));
  } catch {
    throw new AuthError('Your session is invalid or expired. Sign in again.');
  }
  // Optional: pin the token to the frontend origin(s) that are allowed to call us.
  const origins = String(env.CLERK_ALLOWED_ORIGINS || '').split(/[\s,]+/).filter(Boolean);
  if (origins.length && payload.azp && !origins.includes(payload.azp)) {
    throw new AuthError('Request origin is not allowed.', 403);
  }
  if (!payload.sub) throw new AuthError('Token has no subject.');
  return { userId: payload.sub, payload };
}
