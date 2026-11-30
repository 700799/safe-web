/* Clerk sign-in gate. Runs before app.js. In private (Worker) mode it requires sign-in before
   the app is shown or any scan can be requested; in static/dev mode it does nothing. */
(function () {
  'use strict';
  var CLERK_JS = 'https://cdn.jsdelivr.net/npm/@clerk/clerk-js@5.37.0/dist/clerk.browser.js';
  function $(id) { return document.getElementById(id); }
  function body() { return document.body; }
  function startApp() { if (window.SafeWebApp && !window.__SW_STARTED) { window.__SW_STARTED = true; window.SafeWebApp.start(); } else if (!window.SafeWebApp) { setTimeout(startApp, 30); } }

  function loadScript(src, attrs) {
    return new Promise(function (res, rej) {
      var s = document.createElement('script');
      s.src = src; s.async = true; s.crossOrigin = 'anonymous';
      Object.keys(attrs || {}).forEach(function (k) { s.setAttribute(k, attrs[k]); });
      s.onload = res; s.onerror = function () { rej(new Error('Failed to load ' + src)); };
      document.head.appendChild(s);
    });
  }

  function gateMessage(msg) {
    var g = $('gate'); if (!g) return;
    g.hidden = false;
    var box = $('clerk-signin'); if (box) box.textContent = msg;
  }

  async function main() {
    var cfg = {};
    try { cfg = await (await fetch('config.json', { cache: 'no-store' })).json(); } catch (e) { /* static file open */ }
    window.__SAFEWEB_CONFIG = cfg;

    if (cfg.mode !== 'private' || !cfg.clerkPublishableKey) {
      // Static / dev: no gate.
      window.__SAFEWEB_AUTH = { mode: cfg.workerApi ? 'worker' : 'static', api: cfg.workerApi || 'api' };
      body().classList.add('auth-ready');
      startApp();
      return;
    }

    try {
      await loadScript(CLERK_JS, { 'data-clerk-publishable-key': cfg.clerkPublishableKey });
      var Clerk = window.Clerk;
      var clerk = typeof Clerk === 'function' ? new Clerk(cfg.clerkPublishableKey) : Clerk;
      await clerk.load({});
      window.__SAFEWEB_CLERK = clerk;

      var synced = false;
      var sync = function () {
        body().classList.add('auth-ready');
        if (clerk.user) {
          window.__SAFEWEB_AUTH = { mode: 'worker', api: cfg.workerApi || '/api', user: clerk.user, getToken: function () { return clerk.session.getToken(); } };
          body().classList.remove('signed-out'); body().classList.add('signed-in');
          $('gate').hidden = true;
          var ub = $('clerk-user'); if (ub && !ub.childNodes.length) clerk.mountUserButton(ub);
          if (!synced) { synced = true; startApp(); }
        } else {
          body().classList.add('signed-out'); body().classList.remove('signed-in');
          $('gate').hidden = false;
          var box = $('clerk-signin'); box.textContent = ''; clerk.mountSignIn(box);
        }
      };
      clerk.addListener(sync);
      sync();
    } catch (e) {
      body().classList.add('auth-ready', 'signed-out');
      gateMessage('Sign-in could not load. Check the Clerk configuration.');
      if (window.console) console.error(e);
    }
  }

  main();
})();
