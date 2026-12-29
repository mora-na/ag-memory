#!/usr/bin/env node
"use strict";

const { spawn } = require("child_process");

const PLATFORM_PACKAGES = {
  "darwin-arm64": "@mora-na/ag-memory-darwin-arm64",
  "darwin-x64": "@mora-na/ag-memory-darwin-x64",
  "linux-x64": "@mora-na/ag-memory-linux-x64",
  "linux-arm64": "@mora-na/ag-memory-linux-arm64",
};

const key = `${process.platform}-${process.arch}`;
const pkgName = PLATFORM_PACKAGES[key];

if (!pkgName) {
  if (process.platform === "win32") {
    process.stderr.write(
      `ag-memory: native Windows is not supported yet (detected ${key}).\n` +
        `Please run ag-memory inside WSL2 (Linux x64/arm64) or see https://github.com/mora-na/ag-memory#supported-platforms\n`
    );
  } else {
    process.stderr.write(
      `ag-memory: unsupported platform '${key}'. Supported: ${Object.keys(PLATFORM_PACKAGES).join(", ")}.\n`
    );
  }
  process.exit(1);
}

let binPath;
try {
  binPath = require.resolve(`${pkgName}/bin/ag-memory`);
} catch (_err) {
  process.stderr.write(
    `ag-memory: platform package '${pkgName}' is not installed.\n` +
      `Reinstall without omitting optional dependencies (e.g. 'npm install -g @mora-na/ag-memory' or 'npx -y @mora-na/ag-memory mcp').\n`
  );
  process.exit(1);
}

// Use async spawn (NOT spawnSync) so SIGINT/SIGTERM/SIGHUP are forwarded cleanly
// and the Rust MCP server can flush its HitBuffer before exit.
const child = spawn(binPath, process.argv.slice(2), {
  stdio: "inherit",
  env: process.env,
});

const forwardSignals = ["SIGINT", "SIGTERM", "SIGHUP"];
for (const sig of forwardSignals) {
  process.on(sig, () => {
    if (!child.killed) {
      try {
        child.kill(sig);
      } catch (_err) {
        // Child may have already exited.
      }
    }
  });
}

child.on("error", (err) => {
  process.stderr.write(`ag-memory: failed to launch '${binPath}': ${err.message}\n`);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code === null ? 1 : code);
});
