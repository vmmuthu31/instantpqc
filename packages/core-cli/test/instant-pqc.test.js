import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanProject, convertProject, rollbackProject, generateCbom, toSarif } from '../src/index.js';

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
