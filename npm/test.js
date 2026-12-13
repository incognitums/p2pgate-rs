'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const { resolveAssetName, parseSha256Sums, installBinary } = require('./install');

async function main() {
  // 1. Platform mapping
  assert.equal(resolveAssetName('win32', 'x64'), 'p2pgate-rs-windows-x86_64.exe');
  assert.equal(resolveAssetName('linux', 'x64'), 'p2pgate-rs-linux-x86_64-musl');
  assert.equal(resolveAssetName('linux', 'arm64'), 'p2pgate-rs-linux-aarch64-musl');
  assert.throws(() => resolveAssetName('darwin', 'arm64'), /Unsupported platform/);

  // 2. Checksum parser
  const fakePayload = Buffer.from('fake-p2pgate-rs-binary');
  const fakeSha = crypto.createHash('sha256').update(fakePayload).digest('hex');
  const parsed = parseSha256Sums(`${fakeSha}  p2pgate-rs-linux-x86_64-musl\n${'0'.repeat(64)} *p2pgate-rs-windows-x86_64.exe\n`);
  assert.equal(parsed.get('p2pgate-rs-linux-x86_64-musl'), fakeSha);
  assert.equal(parsed.get('p2pgate-rs-windows-x86_64.exe'), '0'.repeat(64));

  // 3. Skip download flag
  const skipped = await installBinary({ env: { P2PGATE_RS_SKIP_DOWNLOAD: '1' } });
  assert.equal(skipped.skipped, true);

  // 4. Verified download & corrupted checksum rejection over local HTTP
  let serveCorrupt = false;
  const srv = http.createServer((req, res) => {
    if (req.url === '/SHA256SUMS.txt') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(`${fakeSha}  p2pgate-rs-linux-x86_64-musl\n`);
      return;
    }
    if (req.url === '/p2pgate-rs-linux-x86_64-musl') {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(serveCorrupt ? Buffer.from('corrupted') : fakePayload);
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'p2pgate_rs_npm_test_'));

  try {
    const okRes = await installBinary({
      platform: 'linux',
      arch: 'x64',
      binDir: tmpDir,
      baseUrl,
      env: {}
    });
    assert.equal(okRes.skipped, false);
    assert.equal(okRes.sha256, fakeSha);
    assert.deepEqual(fs.readFileSync(okRes.targetPath), fakePayload);

    serveCorrupt = true;
    await assert.rejects(
      () => installBinary({ platform: 'linux', arch: 'x64', binDir: tmpDir, baseUrl, env: {} }),
      /SHA-256 mismatch/
    );
  } finally {
    await new Promise((resolve) => srv.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log('4/4 npm wrapper checks passed');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
