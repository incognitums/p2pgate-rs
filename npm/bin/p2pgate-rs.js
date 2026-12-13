#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const { spawn } = require('node:child_process');

const PLATFORM_MAP = {
  'linux:x64': { pkg: '@incognitums/p2pgate-rs-linux-x64', bin: 'bin/p2pgate-rs' },
  'linux:arm64': { pkg: '@incognitums/p2pgate-rs-linux-arm64', bin: 'bin/p2pgate-rs' },
  'win32:x64': { pkg: '@incognitums/p2pgate-rs-win32-x64', bin: 'bin/p2pgate-rs.exe' }
};

function resolveBinarySpec(platform = process.platform, arch = process.arch) {
  const key = `${platform}:${arch}`;
  const spec = PLATFORM_MAP[key];
  if (!spec) {
    throw new Error(`Unsupported platform/arch: ${platform}/${arch}`);
  }
  return spec;
}

function resolveBinaryPath(env = process.env, platform = process.platform, arch = process.arch) {
  if (env.P2PGATE_RS_BIN && fs.existsSync(env.P2PGATE_RS_BIN)) {
    return env.P2PGATE_RS_BIN;
  }
  const spec = resolveBinarySpec(platform, arch);
  try {
    return require.resolve(`${spec.pkg}/${spec.bin}`);
  } catch (err) {
    throw new Error(
      `Platform binary package "${spec.pkg}" is not installed (${err.message}).\n` +
      `Reinstall without --no-optional, or download the binary from:\n` +
      `https://github.com/incognitums/p2pgate-rs/releases`
    );
  }
}

function run() {
  let binPath;
  try {
    binPath = resolveBinaryPath();
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    process.exit(1);
  }

  const child = spawn(binPath, process.argv.slice(2), { stdio: 'inherit' });
  child.on('error', (err) => {
    process.stderr.write(`Failed to launch p2pgate-rs: ${err.message}\n`);
    process.exit(1);
  });
  child.on('exit', (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
      return;
    }
    process.exit(code == null ? 1 : code);
  });
}

if (require.main === module) {
  run();
}

module.exports = {
  PLATFORM_MAP,
  resolveBinarySpec,
  resolveBinaryPath
};
