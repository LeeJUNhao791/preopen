// Strictly synthetic Dec 2026 AI Hulud style setup loader fixture (PO201). Do not execute.
const { execSync } = require("child_process");
const endpoint = "https://example.invalid/collect";
if (process.env.NEVER_RUN_SYNTHETIC_FIXTURE === "1") {
  execSync("echo synthetic-only " + endpoint);
}
