import fs from 'node:fs';
import path from 'node:path';

const PREFLIGHT_EXTENSIONS = new Set(['.sql', '.prisma', '.py', '.ts', '.js', '.go', '.java']);
const IGNORED = new Set(['node_modules', '.git', 'dist', 'build', 'target', '.venv', 'venv', '.instant-pqc-backup']);

const CRYPTO_FIELD_NAMES = /(?:public_key|pub_key|signature|sig|cert|certificate|token|jwt|kem_ct|ciphertext)/i;

/**
 * Scans SQL migrations, ORM schemas (Prisma, SQLAlchemy, TypeORM), and cookie/JWT
 * configs for field lengths that would truncate ML-KEM / ML-DSA keys or signatures.
 */
export function runSizePreflight(targetDir) {
  const absRoot = path.resolve(targetDir);
  if (!fs.existsSync(absRoot)) {
    throw new Error(`Target path does not exist: ${absRoot}`);
  }

  const warnings = [];
  let filesScanned = 0;

  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (IGNORED.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && PREFLIGHT_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
        filesScanned++;
        const rel = path.relative(absRoot, full);
        const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/);

        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];

          // Match SQL VARCHAR(N) / CHAR(N), SQLAlchemy String(N), TypeORM length: N
          const sizeMatch =
            line.match(/(?:VARCHAR|NVARCHAR|CHAR)\s*\(\s*(\d+)\s*\)/i) ||
            line.match(/String\s*\(\s*(\d+)\s*\)/) ||
            line.match(/length\s*:\s*(\d+)/);

          if (sizeMatch && CRYPTO_FIELD_NAMES.test(line)) {
            const maxLen = Number(sizeMatch[1]);
            if (maxLen < 4627) {
              warnings.push({
                file: rel,
                line: i + 1,
                type: 'DB_COLUMN_TRUNCATION',
                configuredBytes: maxLen,
                requiredBytes: 4627,
                message: `Field length ${maxLen}B may truncate ML-DSA-65 (~3,309B) / ML-DSA-87 (~4,627B) or Base64-encoded ML-KEM-1024 keys. Recommend TEXT or VARCHAR(8192).`,
                preview: line.trim()
              });
            }
          }

          // Match Prisma @db.VarChar(N)
          const prismaMatch = line.match(/@db\.VarChar\s*\(\s*(\d+)\s*\)/i);
          if (prismaMatch && CRYPTO_FIELD_NAMES.test(line)) {
            const maxLen = Number(prismaMatch[1]);
            if (maxLen < 4627) {
              warnings.push({
                file: rel,
                line: i + 1,
                type: 'PRISMA_COLUMN_TRUNCATION',
                configuredBytes: maxLen,
                requiredBytes: 4627,
                message: `Prisma @db.VarChar(${maxLen}) is too small for PQC signatures/keys; use @db.Text.`,
                preview: line.trim()
              });
            }
          }

          // Match HTTP Cookie storing JWTs (browsers enforce ~4096B cookie limit)
          if (/res\.cookie\s*\(\s*['"][^'"]*(?:jwt|token|auth|session)[^'"]*['"]/i.test(line)) {
            warnings.push({
              file: rel,
              line: i + 1,
              type: 'COOKIE_4KB_LIMIT',
              configuredBytes: 4096,
              requiredBytes: 4627,
              message: 'Storing ML-DSA-65/87 signed JWTs in HTTP cookies can exceed the 4KB browser cookie limit; use opaque session IDs or Authorization headers.',
              preview: line.trim()
            });
          }
        }
      }
    }
  }

  walk(absRoot);

  return {
    root: absRoot,
    filesScanned,
    totalWarnings: warnings.length,
    passed: warnings.length === 0,
    warnings
  };
}
