'use client';
import { useEffect, useRef } from 'react';

const SRC = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
let loading;
function load() {
  if (typeof window !== 'undefined' && window.turnstile) return Promise.resolve();
  if (!loading) {
    loading = new Promise((res, rej) => {
      const s = document.createElement('script');
      s.src = SRC; s.async = true; s.defer = true; s.onload = res; s.onerror = rej;
      document.head.appendChild(s);
    });
  }
  return loading;
}

// Renders the Turnstile widget. A fresh token is required for every scan: bump `resetSignal`
// after each submit to force a new solve.
export default function Turnstile({ siteKey, onToken, resetSignal }) {
  const ref = useRef(null);
  const wid = useRef(null);
  useEffect(() => {
    let cancelled = false;
    load().then(() => {
      if (cancelled || !ref.current || wid.current != null || !window.turnstile) return;
      wid.current = window.turnstile.render(ref.current, {
        sitekey: siteKey,
        callback: (t) => onToken(t),
        'expired-callback': () => onToken(''),
        'error-callback': () => onToken(''),
      });
    }).catch(() => {});
    return () => { cancelled = true; try { if (wid.current != null) window.turnstile.remove(wid.current); } catch { /* noop */ } wid.current = null; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [siteKey]);

  useEffect(() => {
    if (resetSignal && wid.current != null && window.turnstile) {
      try { window.turnstile.reset(wid.current); } catch { /* noop */ }
      onToken('');
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [resetSignal]);

  if (!siteKey) return <p className="muted err">CAPTCHA is not configured (set NEXT_PUBLIC_TURNSTILE_SITE_KEY).</p>;
  return <div ref={ref} className="turnstile" />;
}
