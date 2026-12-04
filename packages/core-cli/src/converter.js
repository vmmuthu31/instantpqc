import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { scanProject } from './scanner.js';
import { getAdapterForLanguage } from './adapters.js';

function backupFile(rootDir, filePath) {
  const rel = path.relative(rootDir, filePath);
  const backupPath = path.join(rootDir, '.instant-pqc-backup', rel);
  fs.mkdirSync(path.dirname(backupPath), { recursive: true });
  fs.copyFileSync(filePath, backupPath);
}

function updateManifest(manifest, dryRun, rootDir, noBackup) {
  const content = fs.readFileSync(manifest.path, 'utf8');
  let updated = content;
  let addedDependency = null;

  if (manifest.name === 'package.json') {
    try {
      const pkg = JSON.parse(content);
      pkg.dependencies = pkg.dependencies || {};
      if (!pkg.dependencies['@noble/post-quantum']) {
        pkg.dependencies['@noble/post-quantum'] = '^0.2.1';
        updated = JSON.stringify(pkg, null, 2) + '\n';
        addedDependency = '@noble/post-quantum@^0.2.1';
      }
    } catch {
      return null;
    }
  } else if (manifest.name === 'requirements.txt') {
    if (!content.includes('pqcrypto')) {
      updated = content.trimEnd() + '\npqcrypto>=0.3.0\n';
      addedDependency = 'pqcrypto>=0.3.0';
    }
  } else if (manifest.name === 'pyproject.toml') {
    if (!content.includes('pqcrypto')) {
      if (content.includes('dependencies = [')) {
        updated = content.replace(
          /dependencies\s*=\s*\[/,
          'dependencies = [\n    "pqcrypto>=0.3.0",'
        );
      } else {
        updated = content.trimEnd() + '\n# [Instant-PQC] Add pqcrypto>=0.3.0 to dependencies\n';
      }
      addedDependency = 'pqcrypto>=0.3.0';
    }
  } else if (manifest.name === 'go.mod') {
    if (!content.includes('github.com/cloudflare/circl')) {
      updated = content.trimEnd() + '\nrequire github.com/cloudflare/circl v1.5.0 // [Instant-PQC]\n';
      addedDependency = 'github.com/cloudflare/circl@v1.5.0';
    }
  } else if (manifest.name === 'Cargo.toml') {
    if (!content.includes('pqcrypto-mlkem')) {
      if (content.includes('[dependencies]')) {
        updated = content.replace(
          '[dependencies]',
          '[dependencies]\npqcrypto-mlkem = "0.1" # [Instant-PQC]\npqcrypto-mldsa = "0.1" # [Instant-PQC]'
        );
      } else {
        updated =
          content.trimEnd() +
          '\n[dependencies]\npqcrypto-mlkem = "0.1" # [Instant-PQC]\npqcrypto-mldsa = "0.1" # [Instant-PQC]\n';
      }
      addedDependency = 'pqcrypto-mlkem, pqcrypto-mldsa';
    }
  } else if (manifest.name === 'pom.xml') {
    if (!content.includes('bcprov-jdk18on') && content.includes('</dependencies>')) {
      const bcDep = `        <!-- [Instant-PQC] NIST ML-KEM & ML-DSA Provider -->
        <dependency>
            <groupId>org.bouncycastle</groupId>
            <artifactId>bcprov-jdk18on</artifactId>
            <version>1.79</version>
        </dependency>
    </dependencies>`;
      updated = content.replace('</dependencies>', bcDep);
      addedDependency = 'org.bouncycastle:bcprov-jdk18on:1.79';
    }
  } else if (manifest.name === 'CMakeLists.txt') {
    if (!content.includes('liboqs')) {
      updated =
        content.trimEnd() +
        '\n# [Instant-PQC] Post-Quantum Cryptography (liboqs)\nfind_package(liboqs CONFIG QUIET)\n';
      addedDependency = 'liboqs';
    }
  }

  if (updated !== content && addedDependency) {
    if (!dryRun) {
      if (!noBackup) backupFile(rootDir, manifest.path);
      fs.writeFileSync(manifest.path, updated, 'utf8');
    }
    return {
      file: manifest.relativePath,
      addedDependency
    };
  }
  return null;
}

function transformSourceLine(line, language, mode) {
  if (line.includes('[Instant-PQC]') || line.includes('X25519MLKEM768')) {
    return { line, changed: false, action: null };
  }

  const isCnsa2 = mode === 'cnsa2';
  const isHybrid = mode === 'hybrid';
  const kemLabel = isCnsa2 ? 'ML-KEM-1024' : isHybrid ? 'X25519+ML-KEM-768' : 'ML-KEM-768';
  const sigLabel = isCnsa2 ? 'ML-DSA-87' : isHybrid ? 'Ed25519+ML-DSA-65' : 'ML-DSA-65';
  const jsHashTarget = isCnsa2 ? 'sha384' : 'sha3-256';
  const pyHashTarget = isCnsa2 ? 'sha384' : 'sha3_256';

  // JS / TS transformations
  if (language === 'javascript' || language === 'typescript') {
    if (/createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/.test(line)) {
      return {
        line: line.replace(
          /createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/g,
          `createHash('${jsHashTarget}')`
        ) + ` // [Instant-PQC] Upgraded weak hash to ${jsHashTarget.toUpperCase()}`,
        changed: true,
        action: `Upgraded MD5/SHA-1 -> ${jsHashTarget.toUpperCase()}`
      };
    }
    if (/['"]aes-128-(gcm|cbc|ctr)['"]/.test(line)) {
      return {
        line: line.replace(/['"]aes-128-(gcm|cbc|ctr)['"]/g, "'aes-256-gcm'") +
          ' // [Instant-PQC] Upgraded AES-128 -> AES-256-GCM',
        changed: true,
        action: 'Upgraded AES-128 -> AES-256-GCM'
      };
    }
    if (/generateKeyPair(?:Sync)?\s*\(\s*['"](?:rsa|ec|dsa|ed25519|x25519)['"]/.test(line) ||
        /create(?:DiffieHellman|ECDH)\s*\(/.test(line) ||
        /(?:https|tls)\.createServer\s*\(/.test(line) ||
        /algorithm\s*:\s*['"](?:RS256|RS384|RS512|ES256|ES384|ES512)['"]/.test(line)) {
      return {
        line: `${line} // [Instant-PQC] Migrate to ${kemLabel} / ${sigLabel} via instant_pqc_adapter`,
        changed: true,
        action: `Annotated classical crypto for ${kemLabel} / ${sigLabel}`
      };
    }
  }

  // Python transformations
  if (language === 'python') {
    if (/hashlib\.(?:md5|sha1)\s*\(/.test(line)) {
      return {
        line: line.replace(/hashlib\.(?:md5|sha1)\s*\(/g, `hashlib.${pyHashTarget}(`) +
          `  # [Instant-PQC] Upgraded weak hash to ${pyHashTarget.toUpperCase()}`,
        changed: true,
        action: `Upgraded MD5/SHA-1 -> hashlib.${pyHashTarget}`
      };
    }
    if (/(?:rsa|ec|dsa|dh|x25519|ed25519)\.(?:generate_private_key|generate_parameters|X25519PrivateKey|Ed25519PrivateKey)/.test(line) ||
        /ssl\.(?:create_default_context|SSLContext)\s*\(/.test(line)) {
      return {
        line: `${line}  # [Instant-PQC] Use instant_pqc_adapter (${kemLabel} / TLS 1.3)`,
        changed: true,
        action: `Annotated Python classical crypto for ${kemLabel}`
      };
    }
  }

  // Go transformations
  if (language === 'go') {
    if (/"(?:crypto\/rsa|crypto\/ecdsa|crypto\/elliptic|crypto\/dsa|crypto\/md5|crypto\/sha1)"/.test(line) ||
        /&?tls\.Config\s*\{/.test(line)) {
      return {
        line: `${line} // [Instant-PQC] Use NewPQCTLSConfig / circl (${kemLabel})`,
        changed: true,
        action: `Annotated Go crypto/TLS for ${kemLabel}`
      };
    }
  }

  // Rust transformations
  if (language === 'rust') {
    if (/\bAes128\b/.test(line)) {
      return {
        line: line.replace(/\bAes128\b/g, 'Aes256Gcm') +
          ' // [Instant-PQC] Upgraded Aes128 -> Aes256Gcm',
        changed: true,
        action: 'Upgraded Aes128 -> Aes256Gcm'
      };
    }
    if (/\b(?:RsaPrivateKey|RsaPublicKey|SigningKey|EphemeralSecret|p256::|k256::|x25519_dalek::|ed25519_dalek::)/.test(line)) {
      return {
        line: `${line} // [Instant-PQC] Migrate to pqcrypto_mlkem / pqcrypto_mldsa`,
        changed: true,
        action: `Annotated Rust classical crypto for ${kemLabel}`
      };
    }
  }

  // Java transformations
  if (language === 'java') {
    if (/MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-1|SHA1)"\s*\)/.test(line)) {
      return {
        line: line.replace(
          /MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-1|SHA1)"\s*\)/g,
          'MessageDigest.getInstance("SHA3-256")'
        ) + ' // [Instant-PQC] Upgraded weak hash to SHA3-256',
        changed: true,
        action: 'Upgraded MD5/SHA-1 -> SHA3-256'
      };
    }
    if (/KeyPairGenerator\.getInstance\s*\(\s*"(?:RSA|EC|DSA|DiffieHellman|ECDH)"\s*\)/.test(line) ||
        /Signature\.getInstance\s*\(\s*"[^"]*(?:RSA|ECDSA|DSA)[^"]*"\s*\)/.test(line)) {
      return {
        line: `${line} // [Instant-PQC] Migrate to InstantPqcAdapter (${kemLabel} / ${sigLabel})`,
        changed: true,
        action: `Annotated Java JCA call for ${kemLabel} / ${sigLabel}`
      };
    }
  }

  // C++ transformations
  if (language === 'cpp') {
    if (/\bEVP_aes_128_(?:gcm|cbc|ctr)\b/.test(line)) {
      return {
        line: line.replace(/\bEVP_aes_128_(?:gcm|cbc|ctr)\b/g, 'EVP_aes_256_gcm') +
          ' // [Instant-PQC] Upgraded AES-128 -> AES-256-GCM',
        changed: true,
        action: 'Upgraded EVP_aes_128 -> EVP_aes_256_gcm'
      };
    }
    if (/\b(?:RSA_generate_key|RSA_new|EC_KEY_new|DH_new|EVP_PKEY_RSA|EVP_PKEY_EC|EVP_PKEY_X25519|EVP_PKEY_ED25519)\b/.test(line)) {
      return {
        line: `${line} // [Instant-PQC] Migrate to liboqs (${kemLabel} / ${sigLabel})`,
        changed: true,
        action: `Annotated C++ OpenSSL call for ${kemLabel}`
      };
    }
  }

  // IaC / Proxy TLS transformations (Nginx, Envoy, Terraform)
  if (language === 'iac') {
    if (/ssl_protocols\s+[^;]*(?:TLSv1(?:\.0|\.1|\.2)?)/.test(line)) {
      return {
        line: line.replace(/ssl_protocols\s+[^;]+;/, 'ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519MLKEM768:X25519;') +
          ' # [Instant-PQC] Enforced TLS 1.3 + X25519MLKEM768',
        changed: true,
        action: 'Upgraded Nginx ssl_protocols -> TLSv1.3 + X25519MLKEM768'
      };
    }
    if (/tls_min_version\s*=\s*"1\.[012]"/.test(line)) {
      return {
        line: line.replace(/tls_min_version\s*=\s*"1\.[012]"/, 'tls_min_version = "1.3"') +
          ' # [Instant-PQC] Enforced TLS 1.3',
        changed: true,
        action: 'Upgraded Terraform tls_min_version -> 1.3'
      };
    }
  }

  return { line, changed: false, action: null };
}

/**
 * Generates a git-apply compatible unified diff for a single file.
 */
export function createUnifiedDiff(relPath, oldLines, newLines) {
  const norm = relPath.replace(/\\/g, '/');
  const header = [`--- a/${norm}`, `+++ b/${norm}`];
  const hunks = [];

  for (let i = 0; i < Math.max(oldLines.length, newLines.length); i++) {
    const oldLine = oldLines[i];
    const newLine = newLines[i];
    if (oldLine !== newLine) {
      const start = Math.max(0, i - 2);
      const end = Math.min(Math.max(oldLines.length, newLines.length), i + 3);
      const oldSlice = oldLines.slice(start, end);
      const newSlice = newLines.slice(start, end);
      const oldCount = oldSlice.length;
      const newCount = newSlice.join('\n').split('\n').length;
      hunks.push(`@@ -${start + 1},${oldCount} +${start + 1},${newCount} @@`);
      for (let k = start; k < end; k++) {
        if (oldLines[k] === newLines[k]) {
          hunks.push(` ${oldLines[k] ?? ''}`);
        } else {
          if (oldLines[k] !== undefined) hunks.push(`-${oldLines[k]}`);
          if (newLines[k] !== undefined) {
            for (const nl of newLines[k].split('\n')) {
              hunks.push(`+${nl}`);
            }
          }
        }
      }
      i = end - 1;
    }
  }

  return hunks.length ? [...header, ...hunks].join('\n') + '\n' : '';
}

/**
 * Converts a project to Post-Quantum Cryptography standards in a single operation.
 */
export function convertProject(targetDir, options = {}) {
  const {
    mode = 'hybrid',
    dryRun = false,
    diffOnly = false,
    noBackup = false,
    verifyBuild = null
  } = options;

  const skipWrites = dryRun || diffOnly;
  const scanBefore = scanProject(targetDir);
  const rootDir = scanBefore.project.root;

  const manifestUpdates = [];
  for (const manifest of scanBefore.project.manifests) {
    const res = updateManifest(manifest, skipWrites, rootDir, noBackup);
    if (res) manifestUpdates.push(res);
  }

  const fileChanges = [];
  const fileDiffs = [];
  const patchChunks = [];
  for (const file of scanBefore.project.files) {
    const content = fs.readFileSync(file.path, 'utf8');
    const lines = content.split(/\r?\n/);
    const actions = [];
    let modified = false;

    const newLines = lines.map((line, index) => {
      const res = transformSourceLine(line, file.language, mode);
      if (res.changed) {
        modified = true;
        actions.push({ line: index + 1, action: res.action });
      }
      return res.line;
    });

    if (modified) {
      const patch = createUnifiedDiff(file.relativePath, lines, newLines);
      if (patch) patchChunks.push(patch);
      fileDiffs.push({
        file: file.relativePath,
        language: file.language,
        before: content,
        after: newLines.join('\n'),
        patch
      });
      if (!skipWrites) {
        if (!noBackup) backupFile(rootDir, file.path);
        fs.writeFileSync(file.path, newLines.join('\n'), 'utf8');
      }
      fileChanges.push({
        file: file.relativePath,
        language: file.language,
        changesCount: actions.length,
        actions
      });
    }
  }

  // Generate PQC adapter files for each detected language
  const adaptersGenerated = [];
  const seenAdapterNames = new Set();
  for (const lang of scanBefore.project.languages) {
    const adapter = getAdapterForLanguage(lang, mode);
    if (!adapter || seenAdapterNames.has(adapter.filename)) continue;
    seenAdapterNames.add(adapter.filename);

    const adapterDir = fs.existsSync(path.join(rootDir, 'src'))
      ? path.join(rootDir, 'src')
      : rootDir;
    const adapterPath = path.join(adapterDir, adapter.filename);

    if (!skipWrites) {
      fs.writeFileSync(adapterPath, adapter.content, 'utf8');
    }
    adaptersGenerated.push(path.relative(rootDir, adapterPath));
  }

  const patchContent = patchChunks.join('\n');
  if (diffOnly && !dryRun) {
    fs.writeFileSync(path.join(rootDir, 'instant-pqc.patch'), patchContent, 'utf8');
  }

  const report = {
    tool: 'Instant PQC',
    version: '1.0.0',
    mode,
    dryRun,
    diffOnly,
    timestamp: new Date().toISOString(),
    targetRoot: rootDir,
    languagesDetected: scanBefore.project.languages,
    findingsBefore: scanBefore.summary.totalFindings,
    manifestUpdates,
    fileChanges,
    fileDiffs,
    patchContent,
    adaptersGenerated
  };

  if (!skipWrites) {
    fs.writeFileSync(
      path.join(rootDir, 'pqc-manifest.json'),
      JSON.stringify(report, null, 2) + '\n',
      'utf8'
    );

    const mdLines = [
      '# Instant PQC Migration Report',
      '',
      `- **Mode**: \`${mode}\` (${mode === 'strict' ? 'Pure NIST PQC' : 'Hybrid Classical + PQC'})`,
      `- **Target**: \`${rootDir}\``,
      `- **Languages Detected**: ${report.languagesDetected.join(', ') || 'None'}`,
      `- **Findings Addressed**: ${report.findingsBefore}`,
      '',
      '## Dependency Updates',
      ...(manifestUpdates.length
        ? manifestUpdates.map((m) => `- \`${m.file}\`: added \`${m.addedDependency}\``)
        : ['- No manifest changes required']),
      '',
      '## Generated PQC Adapters',
      ...(adaptersGenerated.length
        ? adaptersGenerated.map((a) => `- \`${a}\``)
        : ['- None']),
      '',
      '## Modified Source Files',
      ...(fileChanges.length
        ? fileChanges.map((f) => `- \`${f.file}\` (${f.changesCount} upgrades)`)
        : ['- No source file modifications needed']),
      ''
    ];
    fs.writeFileSync(
      path.join(rootDir, 'pqc-migration-report.md'),
      mdLines.join('\n'),
      'utf8'
    );

    if (verifyBuild) {
      try {
        execSync(verifyBuild, { cwd: rootDir, stdio: 'pipe' });
        report.buildVerification = { command: verifyBuild, passed: true };
      } catch (err) {
        if (!noBackup) {
          rollbackProject(rootDir);
        }
        throw new Error(
          `Build verification failed ('${verifyBuild}'); changes were automatically rolled back. ${err.message}`
        );
      }
    }
  }

  return report;
}

/**
 * Restores files backed up in .instant-pqc-backup/ and removes generated artifacts.
 */
export function rollbackProject(targetDir) {
  const rootDir = path.resolve(targetDir);
  const backupDir = path.join(rootDir, '.instant-pqc-backup');
  if (!fs.existsSync(backupDir)) {
    throw new Error(`No backup directory found at ${backupDir}`);
  }

  const restoredFiles = [];
  function walkRestore(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walkRestore(full);
      } else if (entry.isFile()) {
        const rel = path.relative(backupDir, full);
        const dest = path.join(rootDir, rel);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.copyFileSync(full, dest);
        restoredFiles.push(rel);
      }
    }
  }

  walkRestore(backupDir);
  fs.rmSync(backupDir, { recursive: true, force: true });

  for (const artifact of ['pqc-manifest.json', 'pqc-migration-report.md']) {
    const p = path.join(rootDir, artifact);
    if (fs.existsSync(p)) fs.unlinkSync(p);
  }

  return {
    root: rootDir,
    restoredFiles
  };
}
