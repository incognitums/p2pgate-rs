#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

const binName = process.platform === 'win32' ? 'p2pgate-rs-bin.exe' : 'p2pgate-rs-bin';
const binPath = path.join(__dirname, binName);

if (!fs.existsSync(binPath)) {
  process.stderr.write(
    `p2pgate-rs binary not found at ${binPath}.\n` +
    `Re-run: node ${path.resolve(__dirname, '..', 'install.js')}\n`
  );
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
