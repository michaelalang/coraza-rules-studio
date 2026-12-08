import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

const root = fileURLToPath(new URL("..", import.meta.url));

function startStudio() {
  const child = spawn(process.execPath, ["server/studio.mjs"], {
    cwd: root,
    env: { ...process.env, PORT: "0", STUDIO_HTTPD: "" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  child.stdout.on("data", (chunk) => {
    output += chunk;
  });
  child.stderr.on("data", (chunk) => {
    output += chunk;
  });
  const started = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(output || "The server did not start.")), 3000);
    child.stdout.on("data", () => {
      if (!output.includes("listening")) return;
      clearTimeout(timer);
      resolve();
    });
  });
  return { child, started };
}

async function exitCode(child) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("The server kept running after the stop signal."));
    }, 3000);
    child.on("exit", (status) => {
      clearTimeout(timer);
      resolve(status);
    });
  });
}

for (const signal of ["SIGINT", "SIGTERM"]) {
  test(`the studio server exits on ${signal}`, async () => {
    const { child, started } = startStudio();
    try {
      await started;
      child.kill(signal);
      assert.equal(await exitCode(child), 0);
    } finally {
      if (child.exitCode == null && child.signalCode == null) child.kill("SIGKILL");
    }
  });
}
