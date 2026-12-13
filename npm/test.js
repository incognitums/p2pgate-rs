'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const pkg = require('./package.json');
const { resolveBinarySpec } = require('./bin/p2pgate-rs');
const { TARGETS, stagePlatformPackages } = require('./scripts/stage-platform-packages');

async function main() {
  // 1. Zero install-script check (Socket.dev green supply-chain requirement)
  const scripts = pkg.scripts || {};
  assert.equal(scripts.preinstall, undefined, 'preinstall must not be set');
  assert.equal(scripts.install, undefined, 'install must not be set');
  assert.equal(scripts.postinstall, undefined, 'postinstall must not be set');

  const optDeps = pkg.optionalDependencies || {};
  for (const t of TARGETS) {
    assert.equal(optDeps[t.pkgName], pkg.version, `${t.pkgName} version must match ${pkg.version}`);
  }

  // 2. Binary spec mapping
  assert.deepEqual(resolveBinarySpec('linux', 'x64'), {
    pkg: '@incognitums/p2pgate-rs-linux-x64',
    bin: 'bin/p2pgate-rs'
  });
  assert.deepEqual(resolveBinarySpec('linux', 'arm64'), {
    pkg: '@incognitums/p2pgate-rs-linux-arm64',
    bin: 'bin/p2pgate-rs'
  });
  assert.deepEqual(resolveBinarySpec('win32', 'x64'), {
    pkg: '@incognitums/p2pgate-rs-win32-x64',
    bin: 'bin/p2pgate-rs.exe'
  });
  assert.throws(() => resolveBinarySpec('darwin', 'arm64'), /Unsupported platform/);

  // 3. Platform package staging from local dir
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'p2pgate_rs_stage_test_'));
  const fakeDist = path.join(tmpRoot, 'dist');
  const stageOut = path.join(tmpRoot, 'stage');
  fs.mkdirSync(fakeDist, { recursive: true });

  try {
    for (const t of TARGETS) {
      fs.writeFileSync(path.join(fakeDist, t.asset), Buffer.from(`dummy-${t.pkgName}`));
    }
    const staged = await stagePlatformPackages({
      fromDir: fakeDist,
      outDir: stageOut
    });
    assert.equal(staged.length, 3);
    for (const item of staged) {
      const stagedPkg = JSON.parse(fs.readFileSync(path.join(item.pkgDir, 'package.json'), 'utf8'));
      assert.equal(stagedPkg.version, pkg.version);
      assert.equal(stagedPkg.scripts, undefined);
      assert.equal(fs.existsSync(item.binPath), true);
      assert.equal(fs.existsSync(path.join(item.pkgDir, 'LICENSE')), true);
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  console.log('3/3 npm optionalDependencies checks passed');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
