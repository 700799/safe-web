#!/usr/bin/env node
'use strict';
// Debug aid: run mitmproxy in front of the scanner's headless browser so you can intercept,
// log and inspect the raw HTTP requests and responses a scan makes while iterating.
//
//   node bin/debug-proxy.js            # starts mitmdump on :8080, writes a flow log
//   (in another shell) SAFEWEB_BROWSER_PROXY=http://127.0.0.1:8080 node bin/scan.js <url> --active
//
// The browser is launched with ignoreHTTPSErrors, so mitmproxy's TLS interception needs no CA
// install. mitmproxy itself is not bundled; install it with `pipx install mitmproxy` (or
// `brew install mitmproxy`). mitmweb gives a browsable UI of every flow.
const { spawn } = require('node:child_process');
const path = require('node:path');

const port = +process.argv[2] || 8080;
const bin = process.env.SAFEWEB_MITM_BIN || 'mitmdump';
const flows = path.join(process.cwd(), 'safeweb-flows.mitm');

const child = spawn(bin, ['--listen-host', '127.0.0.1', '-p', String(port), '-w', flows, '--set', 'flow_detail=2'], { stdio: 'inherit' });

child.on('error', (e) => {
  if (e.code === 'ENOENT') {
    process.stderr.write(
      `Could not find "${bin}". Install mitmproxy first:\n` +
      `  pipx install mitmproxy      (or: brew install mitmproxy)\n\n` +
      `Then re-run this, and point a scan at it:\n` +
      `  SAFEWEB_BROWSER_PROXY=http://127.0.0.1:${port} node bin/scan.js <url> --active\n\n` +
      `Open the recorded flows later with:  mitmweb -r ${flows}\n`,
    );
  } else process.stderr.write(String(e.message) + '\n');
  process.exit(1);
});

process.stderr.write(
  `mitmproxy listening on http://127.0.0.1:${port}  (flows → ${flows})\n` +
  `Point a scan at it in another shell:\n` +
  `  SAFEWEB_BROWSER_PROXY=http://127.0.0.1:${port} node bin/scan.js <url> --active\n`,
);
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => child.kill(sig));
child.on('exit', (code) => process.exit(code || 0));
