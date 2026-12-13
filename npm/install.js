'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const path = require('node:path');

const pkg = require('./package.json');

function resolveAssetName(platform = process.platform, arch = process.arch) {
  if (platform === 'win32' && arch === 'x64') {
    return 'p2pgate-rs-windows-x86_64.exe';
  }
  if (platform === 'linux' && arch === 'x64') {
    return 'p2pgate-rs-linux-x86_64-musl';
  }
  if (platform === 'linux' && arch === 'arm64') {
    return 'p2pgate-rs-linux-aarch64-musl';
  }
  throw new Error(`Unsupported platform/arch: ${platform}/${arch}`);
}

function parseSha256Sums(text) {
  const map = new Map();
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = line.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (m) {
      map.set(path.basename(m[2].trim()), m[1].toLowerCase());
    }
  }
  return map;
}

function downloadBuffer(urlStr, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(urlStr);
    } catch (err) {
      reject(new Error(`Invalid URL: ${urlStr}`));
      return;
    }
    const client = parsed.protocol === 'http:' ? http : https;
    const req = client.get(
      parsed,
      { headers: { 'user-agent': `p2pgate-rs-npm/${pkg.version}` }, timeout: 60000 },
      (res) => {
        if (
          res.statusCode &&
          res.statusCode >= 300 &&
          res.statusCode < 400 &&
          res.headers.location
        ) {
          res.resume();
          if (redirectsLeft <= 0) {
            reject(new Error(`Too many redirects fetching ${urlStr}`));
            return;
          }
          const nextUrl = new URL(res.headers.location, parsed).toString();
          resolve(downloadBuffer(nextUrl, redirectsLeft - 1));
          return;
        }
        if (res.statusCode !== 200) {
          res.resume();
          reject(new Error(`HTTP ${res.statusCode} fetching ${urlStr}`));
          return;
        }
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve(Buffer.concat(chunks)));
        res.on('error', reject);
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error(`Timeout fetching ${urlStr}`));
    });
    req.on('error', reject);
  });
}

async function installBinary(options = {}) {
  const env = options.env || process.env;
  if (env.P2PGATE_RS_SKIP_DOWNLOAD === '1') {
    return { skipped: true };
  }
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const binDir = options.binDir || path.join(__dirname, 'bin');
  const assetName = resolveAssetName(platform, arch);
  const baseUrl = String(
    options.baseUrl ||
      env.P2PGATE_RS_DOWNLOAD_BASE_URL ||
      `https://github.com/incognitums/p2pgate-rs/releases/download/v${pkg.version}`
  ).replace(/\/+$/, '');

  const sumsUrl = `${baseUrl}/SHA256SUMS.txt`;
  const assetUrl = `${baseUrl}/${assetName}`;

  const sumsBuf = await downloadBuffer(sumsUrl);
  const sums = parseSha256Sums(sumsBuf.toString('utf8'));
  const expectedSha = sums.get(assetName);
  if (!expectedSha) {
    throw new Error(`Checksum for ${assetName} not found in ${sumsUrl}`);
  }

  const binBuf = await downloadBuffer(assetUrl);
  const actualSha = crypto.createHash('sha256').update(binBuf).digest('hex').toLowerCase();
  if (actualSha !== expectedSha) {
    throw new Error(`SHA-256 mismatch for ${assetName}: expected ${expectedSha}, got ${actualSha}`);
  }

  fs.mkdirSync(binDir, { recursive: true });
  const targetName = platform === 'win32' ? 'p2pgate-rs-bin.exe' : 'p2pgate-rs-bin';
  const targetPath = path.join(binDir, targetName);
  const tmpPath = path.join(binDir, `.${targetName}.${process.pid}.tmp`);
  fs.writeFileSync(tmpPath, binBuf);
  if (platform !== 'win32') {
    fs.chmodSync(tmpPath, 0o755);
  }
  fs.renameSync(tmpPath, targetPath);

  return { skipped: false, assetName, targetPath, sha256: actualSha };
}

if (require.main === module) {
  installBinary().then(
    (res) => {
      if (!res.skipped) {
        process.stdout.write(`p2pgate-rs installed (${res.assetName})\n`);
      }
    },
    (err) => {
      process.stderr.write(`p2pgate-rs postinstall failed: ${err.message}\n`);
      process.exit(1);
    }
  );
}

module.exports = { resolveAssetName, parseSha256Sums, installBinary };
