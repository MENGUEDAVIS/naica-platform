import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const targets = [".next", ".turbo", path.join("node_modules", ".cache")];

for (const rel of targets) {
  const p = path.join(root, rel);
  try {
    fs.rmSync(p, { recursive: true, force: true });
    console.log(`[clean] removed ${rel}`);
  } catch (err) {
    console.warn(`[clean] skip ${rel}:`, err?.message ?? err);
  }
}