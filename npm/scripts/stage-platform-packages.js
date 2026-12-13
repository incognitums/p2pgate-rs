'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const path = require('node:path');

const TARGETS = [
  {
    pkgName: '@incognitums/p2pgate-rs-linux-x64',
    dirName: 'p2pgate-rs-linux-x64',
    os: ['linux'],
    cpu: ['x64'],
    asset: 'p2pgate-rs-linux-x86_64-musl',
    binName: 'p2pgate-rs'
  },
  {
    pkgName: '@incognitums/p2pgate-rs-linux-arm64',
    dirName: 'p2pgate-rs-linux-arm64',
    os: ['linux'],
    cpu: ['arm64'],
    asset: 'p2pgate-rs-linux-aarch64-musl',
    binName: 'p2pgate-rs'
  },
  {
    pkgName: '@incognitums/p2pgate-rs-win32-x64',
    dirName: 'p2pgate-rs-win32-x64',
    os: ['win32'],
    cpu: ['x64'],
    asset: 'p2pgate-rs-windows-x86_64.exe',
    binName: 'p2pgate-rs.exe'
  }
];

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

function downloadBuffer(urlStr, userAgent, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const client = parsed.protocol === 'http:' ? http : https;
    const req = client.get(
      parsed,
      { headers: { 'user-agent': userAgent }, timeout: 60000 },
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
          resolve(downloadBuffer(nextUrl, userAgent, redirectsLeft - 1));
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
    req.on('timeout', () => req.destroy(new Error(`Timeout fetching ${urlStr}`)));
    req.on('error', reject);
  });
}

async function stagePlatformPackages(options = {}) {
  const npmRoot = options.npmRoot || path.resolve(__dirname, '..');
  const rootPkg = JSON.parse(fs.readFileSync(path.join(npmRoot, 'package.json'), 'utf8'));
  const version = options.version || rootPkg.version;
  const licensePath = path.join(npmRoot, 'LICENSE');
  const licenseText = fs.existsSync(licensePath) ? fs.readFileSync(licensePath, 'utf8') : '';
  const outDir = options.outDir || path.join(npmRoot, '.stage');
  const fromDir = options.fromDir ? path.resolve(options.fromDir) : null;
  const baseUrl = String(
    options.baseUrl ||
      `https://github.com/incognitums/p2pgate-rs/releases/download/v${version}`
  ).replace(/\/+$/, '');

  let sums = null;
  if (!fromDir) {
    const sumsBuf = await downloadBuffer(`${baseUrl}/SHA256SUMS.txt`, `p2pgate-rs-stage/${version}`);
    sums = parseSha256Sums(sumsBuf.toString('utf8'));
  }

  fs.mkdirSync(outDir, { recursive: true });
  const staged = [];

  for (const t of TARGETS) {
    let binBuf;
    if (fromDir) {
      const srcPath = path.join(fromDir, t.asset);
      if (!fs.existsSync(srcPath)) {
        throw new Error(`Missing staged asset: ${srcPath}`);
      }
      binBuf = fs.readFileSync(srcPath);
    } else {
      const expectedSha = sums.get(t.asset);
      if (!expectedSha) {
        throw new Error(`Checksum for ${t.asset} not found in ${baseUrl}/SHA256SUMS.txt`);
      }
      binBuf = await downloadBuffer(`${baseUrl}/${t.asset}`, `p2pgate-rs-stage/${version}`);
      const actualSha = crypto.createHash('sha256').update(binBuf).digest('hex').toLowerCase();
      if (actualSha !== expectedSha) {
        throw new Error(`SHA-256 mismatch for ${t.asset}: expected ${expectedSha}, got ${actualSha}`);
      }
    }

    const pkgDir = path.join(outDir, t.dirName);
    const binDir = path.join(pkgDir, 'bin');
    fs.mkdirSync(binDir, { recursive: true });

    const binPath = path.join(binDir, t.binName);
    fs.writeFileSync(binPath, binBuf);
    if (!t.binName.endsWith('.exe')) {
      fs.chmodSync(binPath, 0o755);
    }

    const pkgJson = {
      name: t.pkgName,
      version,
      description: `Prebuilt ${t.os[0]}/${t.cpu[0]} binary for p2pgate-rs`,
      license: rootPkg.license || 'Apache-2.0',
      author: rootPkg.author || 'incognitums',
      repository: rootPkg.repository,
      homepage: rootPkg.homepage,
      bugs: rootPkg.bugs,
      os: t.os,
      cpu: t.cpu,
      preferUnplugged: true,
      files: [`bin/${t.binName}`, 'LICENSE', 'README.md'],
      publishConfig: {
        access: 'public'
      }
    };

    fs.writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify(pkgJson, null, 2) + '\n');
    if (licenseText) {
      fs.writeFileSync(path.join(pkgDir, 'LICENSE'), licenseText);
    }
    fs.writeFileSync(
      path.join(pkgDir, 'README.md'),
      `# ${t.pkgName}\n\nPlatform binary (${t.os[0]}/${t.cpu[0]}) for [\`p2pgate-rs\`](https://www.npmjs.com/package/p2pgate-rs).\n`
    );

    staged.push({ pkgName: t.pkgName, pkgDir, binPath, size: binBuf.length });
  }

  return staged;
}

if (require.main === module) {
  const args = process.argv.slice(2);
  let fromDir = null;
  let outDir = null;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--from-dir' && args[i + 1]) {
      fromDir = args[++i];
    } else if (args[i] === '--out-dir' && args[i + 1]) {
      outDir = args[++i];
    }
  }
  stagePlatformPackages({ fromDir, outDir })
    .then((res) => {
      for (const item of res) {
        console.log(`staged ${item.pkgName} (${item.size} bytes) -> ${item.pkgDir}`);
      }
    })
    .catch((err) => {
      console.error(err.message || err);
      process.exit(1);
    });
}

module.exports = {
  TARGETS,
  parseSha256Sums,
  stagePlatformPackages
};
