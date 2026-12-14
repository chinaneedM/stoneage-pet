/**
 * Recover only the exact public #793 Actions ZIP from its Git-based export.
 * Run with Node 24.24.0. See pet-event-replay-recovery.yml for both checkouts.
 * No archive is written unless its whole SHA-256 matches the original download.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { crc32, deflateRawSync } from "node:zlib";

const [, , root, output] = process.argv;
if (!root || !output) throw Error("Expected <export directory> <new ZIP path>");
const digest = bytes => createHash("sha256").update(bytes).digest("hex");
const manifest = readFileSync(join(root, "bundle-manifest.json"));
if (digest(manifest) !== "1ad21d16e6ae880f142019cbd049d8bf8c354788cbe3bee91102f054c3802d04")
  throw Error("Expected the public #793 export manifest");

// Preserve the runner's entry order. Both JSON files were generated two
// seconds later than the staged tools. File mtimes on a fresh checkout differ.
const rows = JSON.parse(manifest).files;
const [fixture] = rows.splice(0, 1);
rows.splice(2, 0, fixture);
rows.unshift({ path: "bundle-manifest.json", sha256: digest(manifest), bytes: manifest.length });

function words(width, items) {
  const out = Buffer.alloc(width * items.length);
  items.forEach((v, i) => out.writeUIntLE(v, width * i, width));
  return out;
}
const u16 = (...v) => words(2, v);
const u32 = (...v) => words(4, v);
const local = [], directory = [];
let offset = 0;
for (const row of rows) {
  const data = readFileSync(join(root, row.path));
  if (row.bytes !== data.length || row.sha256 !== digest(data)) throw Error("Changed " + row.path);
  const name = Buffer.from(row.path);
  const packed = deflateRawSync(data, { level: 6 });
  const time = (15 << 11) | (30 << 5) | (row.path.endsWith(".json") ? 16 : 15);
  const date = ((2026 - 1980) << 9) | (12 << 5) | 13;
  // ZIP 2.0, data descriptor flag, raw DEFLATE, DOS timestamp.
  const header = u16(20, 8, 8, time, date);
  const stats = u32(crc32(data), packed.length, data.length);
  const entry = Buffer.concat([u32(0x04034b50), header, u32(0, 0, 0),
    u16(name.length, 0), name, packed, u32(0x08074b50), stats]);
  local.push(entry);
  directory.push(u32(0x02014b50), u16(0x032d), header, stats,
    u16(name.length, 0, 0, 0, 0), u32(0x81a40020, offset), name);
  offset += entry.length;
}
const index = Buffer.concat(directory);
const archive = Buffer.concat([...local, index, u32(0x06054b50),
  u16(0, 0, rows.length, rows.length), u32(index.length, offset), u16(0)]);
if (digest(archive) !== "1ade279c33b7c1686bab39d8ea652c9df6efa79d1de742302405eeccc8285212")
  throw Error("ZIP differs from artifact 16681389578. Check Node and compression versions.");
writeFileSync(output, archive, { flag: "wx" });
console.log("Verified #793 ZIP", archive.length, digest(archive));
