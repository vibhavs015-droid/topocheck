#!/usr/bin/env node
"use strict";

const path = require("path");
const fs = require("fs");
const { spawnSync } = require("child_process");

const packages = {
  "linux-x64": "@topocheck/cli-linux-x64",
  "linux-arm64": "@topocheck/cli-linux-arm64",
  "darwin-arm64": "@topocheck/cli-darwin-arm64",
  "darwin-x64": "@topocheck/cli-darwin-x64",
  "win32-x64": "@topocheck/cli-win32-x64",
  "win32-arm64": "@topocheck/cli-win32-arm64",
};

const key = `${process.platform}-${process.arch}`;
const packageName = packages[key];
if (!packageName) {
  process.stderr.write(`topocheck: unsupported platform ${key}\n`);
  process.exit(1);
}

let packageDir;
try {
  packageDir = path.dirname(require.resolve(`${packageName}/package.json`));
} catch (err) {
  process.stderr.write(
    `topocheck: missing optional platform package ${packageName}; reinstall @topocheck/cli\n`
  );
  process.exit(1);
}

const binaryName = process.platform === "win32" ? "topocheck.exe" : "topocheck";
const binaryPath = path.join(packageDir, "bin", binaryName);
if (!fs.existsSync(binaryPath)) {
  process.stderr.write(`topocheck: missing packaged binary ${binaryPath}\n`);
  process.exit(1);
}

const result = spawnSync(binaryPath, process.argv.slice(2), {
  stdio: "inherit",
  windowsHide: true,
});

if (result.error) {
  process.stderr.write(`topocheck: failed to launch binary: ${result.error.message}\n`);
  process.exit(1);
}
if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status === null ? 1 : result.status);
