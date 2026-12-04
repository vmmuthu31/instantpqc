import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  scanProject,
  convertProject,
  rollbackProject,
  generateCbom,
  toSarif,
  exportReport,
  loadPolicy,
  evaluatePolicy,
  runPqcBenchmark,
  signArtifact,
  verifyArtifactSignature,
  runSizePreflight,
  startDashboardServer
} from '../src/index.js';

test('scans and converts a multi-language project to PQC', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'instant-pqc-test-'));

  try {
    // Create JS app
    fs.writeFileSync(
      path.join(tmpDir, 'package.json'),
      JSON.stringify({ name: 'demo-app', version: '1.0.0' }, null, 2)
    );
    fs.writeFileSync(
      path.join(tmpDir, 'server.js'),
      [
        "import crypto from 'node:crypto';",
        "const hash = crypto.createHash('md5').update('hello').digest('hex');",
        "const cipher = crypto.createCipheriv('aes-128-gcm', key, iv);",
        "const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });"
      ].join('\n')
    );

    // Create Python service
    fs.writeFileSync(path.join(tmpDir, 'requirements.txt'), 'flask==3.0.0\n');
    fs.writeFileSync(
      path.join(tmpDir, 'service.py'),
      [
        'import hashlib',
        'digest = hashlib.sha1(b"data").hexdigest()'
      ].join('\n')
    );

    // Scan before
    const before = scanProject(tmpDir);
    assert.equal(before.summary.totalFindings, 4);
    assert.ok(before.summary.languagesDetected.includes('javascript'));
    assert.ok(before.summary.languagesDetected.includes('python'));

    // Convert
    const report = convertProject(tmpDir, { mode: 'hybrid' });
    assert.equal(report.manifestUpdates.length, 2);
    assert.ok(report.adaptersGenerated.includes('instant_pqc_adapter.js'));
    assert.ok(report.adaptersGenerated.includes('instant_pqc_adapter.py'));

    // Verify upgraded files
    const updatedJs = fs.readFileSync(path.join(tmpDir, 'server.js'), 'utf8');
    assert.ok(updatedJs.includes("createHash('sha3-256')"));
    assert.ok(updatedJs.includes("'aes-256-gcm'"));
    assert.ok(updatedJs.includes('[Instant-PQC]'));

    const updatedPy = fs.readFileSync(path.join(tmpDir, 'service.py'), 'utf8');
    assert.ok(updatedPy.includes('hashlib.sha3_256('));

    // Verify 0 remaining unmitigated findings
    const after = scanProject(tmpDir);
    assert.equal(after.summary.totalFindings, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('generates NSA 3-step CBOM inventory and supports cnsa2 mode', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'instant-pqc-cnsa2-'));

  try {
    fs.writeFileSync(
      path.join(tmpDir, 'firmware.c'.replace('.c', '.cpp')),
      'PKCS7_sign(cert, key, nullptr, bio, 0);\n'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'app.js'),
      "import crypto from 'node:crypto';\nconst h = crypto.createHash('sha1').update('x').digest('hex');\n"
    );

    const cbom = generateCbom(tmpDir, { writeFile: true });
    assert.equal(cbom.nsaThreeStepAssessment.step2_riskAssessment.firmwareAndRootOfTrustAssets, 1);
    assert.ok(fs.existsSync(path.join(tmpDir, 'cbom.json')));

    const report = convertProject(tmpDir, { mode: 'cnsa2' });
    assert.equal(report.mode, 'cnsa2');
    const updatedApp = fs.readFileSync(path.join(tmpDir, 'app.js'), 'utf8');
    assert.ok(updatedApp.includes("createHash('sha384')"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('exports SARIF 2.1.0, calculates readiness score, and supports rollback', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'instant-pqc-sarif-'));

  try {
    const appPath = path.join(tmpDir, 'hash.js');
    const original = "import crypto from 'node:crypto';\nconst h = crypto.createHash('md5').update('a').digest('hex');\n";
    fs.writeFileSync(appPath, original);

    const scan = scanProject(tmpDir);
    assert.equal(scan.summary.readinessScore, 95);

    const sarif = toSarif(scan);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results.length, 1);

    convertProject(tmpDir, { mode: 'hybrid' });
    assert.notEqual(fs.readFileSync(appPath, 'utf8'), original);

    const rb = rollbackProject(tmpDir);
    assert.ok(rb.restoredFiles.includes('hash.js'));
    assert.equal(fs.readFileSync(appPath, 'utf8'), original);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('detects shadow crypto, PEM keys, IaC TLS, exports all formats, and enforces policy + verify-build rollback', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'instant-pqc-v2-'));

  try {
    fs.writeFileSync(path.join(tmpDir, 'package-lock.json'), '{"packages":{"node_modules/jsonwebtoken":{}}}');
    fs.writeFileSync(path.join(tmpDir, 'nginx.conf'), 'ssl_protocols TLSv1.2 TLSv1.3;\n');
    fs.writeFileSync(path.join(tmpDir, 'leaked.pem'), '-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----\n');
    fs.writeFileSync(path.join(tmpDir, 'pqc-policy.yaml'), 'min_readiness_score: 90\nmax_critical: 0\n');

    const scan = scanProject(tmpDir);
    assert.equal(scan.summary.shadowCryptoCount, 1);
    assert.ok(scan.findings.some((f) => f.ruleId === 'sast-hardcoded-pem-key'));
    assert.ok(scan.findings.some((f) => f.ruleId === 'iac-legacy-tls'));
    assert.equal(scan.moscaRisk.moscaTheorem.breached, true);

    // Universal exports
    assert.ok(exportReport(tmpDir, 'csv').includes('sast-hardcoded-pem-key') === false); // CSV has severity,file,line...
    assert.ok(exportReport(tmpDir, 'csv').includes('leaked.pem'));
    assert.ok(exportReport(tmpDir, 'html').includes('Instant PQC Security'));
    assert.ok(exportReport(tmpDir, 'md').includes("Mosca's Theorem"));
    assert.ok(exportReport(tmpDir, 'ndjson').split('\n').length >= 2);

    // Policy gate should fail
    const policy = loadPolicy(path.join(tmpDir, 'pqc-policy.yaml'));
    const evalRes = evaluatePolicy(scan, policy);
    assert.equal(evalRes.passed, false);
    assert.ok(evalRes.violations.length >= 2);

    // --verify-build auto-rollback on failing build command
    const appJs = path.join(tmpDir, 'app.js');
    const origApp = "import crypto from 'node:crypto';\nconst h = crypto.createHash('md5').update('x').digest('hex');\n";
    fs.writeFileSync(appJs, origApp);

    assert.throws(() => {
      convertProject(tmpDir, { mode: 'hybrid', verifyBuild: 'exit 1' });
    }, /automatically rolled back/);
    assert.equal(fs.readFileSync(appJs, 'utf8'), origApp);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('auto-converts IaC nginx.conf, runs NIST SP 1800-38 bench, and signs/verifies artifacts', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'instant-pqc-sign-'));

  try {
    const nginxPath = path.join(tmpDir, 'nginx.conf');
    fs.writeFileSync(nginxPath, 'ssl_protocols TLSv1.2 TLSv1.3;\n');
    convertProject(tmpDir, { mode: 'hybrid' });
    const updatedNginx = fs.readFileSync(nginxPath, 'utf8');
    assert.ok(updatedNginx.includes('X25519MLKEM768'));

    const bench = runPqcBenchmark(10);
    assert.equal(bench.hostBaseline.verified, true);
    assert.equal(bench.nistSp1800_38_PayloadImpact.mlDsa65_SignatureBytes, 3309);

    const artifact = path.join(tmpDir, 'release.tar.gz');
    fs.writeFileSync(artifact, 'binary-release-bytes');
    const { sigPath } = signArtifact(artifact, { mode: 'cnsa2' });
    assert.ok(fs.existsSync(sigPath));

    const verified = verifyArtifactSignature(artifact);
    assert.equal(verified.verified, true);
    assert.equal(verified.pqcTargetAlgorithm, 'ML-DSA-87 / LMS');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('supports .pqcignore, inline suppression comments, and C#/PHP/Ruby rules', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'instant-pqc-ignore-'));

  try {
    fs.writeFileSync(path.join(tmpDir, '.pqcignore'), 'ignored_dir\n');
    fs.mkdirSync(path.join(tmpDir, 'ignored_dir'));
    fs.writeFileSync(path.join(tmpDir, 'ignored_dir', 'old.cs'), 'var rsa = RSA.Create();\n');

    fs.writeFileSync(
      path.join(tmpDir, 'App.cs'),
      [
        '// instant-pqc-ignore-next-line',
        'var legacy = RSA.Create();',
        'var active = ECDsa.Create();'
      ].join('\n')
    );
    fs.writeFileSync(path.join(tmpDir, 'auth.php'), '<?php $h = md5($pw);\n');
    fs.writeFileSync(path.join(tmpDir, 'keys.rb'), 'k = OpenSSL::PKey::RSA.new(2048)\n');

    const scan = scanProject(tmpDir);
    assert.equal(scan.summary.totalFindings, 3);
    assert.ok(scan.findings.some((f) => f.language === 'csharp' && f.line === 3));
    assert.ok(scan.findings.some((f) => f.language === 'php'));
    assert.ok(scan.findings.some((f) => f.language === 'ruby'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('detects tainted vars, multi-line TLS, Dockerfile OpenSSL, preflight truncation, --diff patch, and live UI server', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'instant-pqc-all7-'));

  try {
    fs.writeFileSync(path.join(tmpDir, 'Dockerfile'), 'FROM node:18-alpine\nRUN npm ci\n');
    const appPath = path.join(tmpDir, 'api.js');
    const origCode = [
      "import crypto from 'node:crypto';",
      "import https from 'node:https';",
      "const hashAlg = 'md5';",
      'const digest = crypto.createHash(hashAlg).update("hi").digest("hex");',
      "const legacyCipher = 'aes-128-gcm';",
      'const srv = https.createServer\n({\n  key: k,\n  cert: c\n});',
      'res.cookie("jwt", token);'
    ].join('\n');
    fs.writeFileSync(appPath, origCode);

    fs.writeFileSync(
      path.join(tmpDir, 'schema.sql'),
      'CREATE TABLE users (id INT, signature VARCHAR(255), public_key VARCHAR(512));\n'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'schema.prisma'),
      'model Cert { id Int @id\n signature String @db.VarChar(255) }\n'
    );

    const scan = scanProject(tmpDir);
    assert.ok(scan.findings.some((f) => f.ruleId === 'docker-legacy-openssl-base'));
    assert.ok(scan.findings.some((f) => f.ruleId === 'sast-tainted-algorithm-var'));
    assert.ok(scan.findings.some((f) => f.ruleId === 'sast-multiline-tls-block'));

    const preflight = runSizePreflight(tmpDir);
    assert.equal(preflight.passed, false);
    assert.ok(preflight.totalWarnings >= 4);

    // Unified .patch diff mode without modifying source files
    const diffReport = convertProject(tmpDir, { diffOnly: true });
    assert.ok(fs.existsSync(path.join(tmpDir, 'instant-pqc.patch')));
    assert.ok(diffReport.patchContent.includes('--- a/'));
    assert.equal(fs.readFileSync(appPath, 'utf8'), origCode);

    // Live UI server
    const { server, url } = await startDashboardServer(tmpDir, 0);
    try {
      const htmlRes = await fetch(url);
      assert.equal(htmlRes.status, 200);
      const html = await htmlRes.text();
      assert.ok(html.includes('Instant PQC'));

      const apiRes = await fetch(`${url}/api/report`);
      assert.equal(apiRes.status, 200);
      const apiJson = await apiRes.json();
      assert.ok(apiJson.scan.findings.length >= 3);
      assert.ok(apiJson.preflight.totalWarnings >= 4);
    } finally {
      server.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
