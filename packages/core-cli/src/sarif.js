/**
 * Converts Instant PQC scan results into SARIF 2.1.0 format
 * for GitHub Code Scanning and CI/CD security gates.
 */
export function toSarif(scanResult) {
  const uniqueRules = new Map();
  for (const f of scanResult.findings) {
    if (!uniqueRules.has(f.ruleId)) {
      uniqueRules.set(f.ruleId, {
        id: f.ruleId,
        name: f.currentAlgorithm,
        shortDescription: {
          text: `${f.currentAlgorithm} -> ${f.recommendedPqc}`
        },
        fullDescription: {
          text: f.description
        },
        properties: {
          tags: ['security', 'pqc', 'post-quantum', f.fipsStandard]
        }
      });
    }
  }

  const results = scanResult.findings.map((f) => ({
    ruleId: f.ruleId,
    level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
    message: {
      text: `${f.currentAlgorithm} is quantum-vulnerable (${f.fipsStandard}). Recommended: ${f.recommendedPqc}.`
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.relativePath.replace(/\\/g, '/')
          },
          region: {
            startLine: f.line
          }
        }
      }
    ]
  }));

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Instant PQC',
            version: '1.0.0',
            informationUri: 'https://github.com/instant-pqc/instant-pqc',
            rules: Array.from(uniqueRules.values())
          }
        },
        results
      }
    ]
  };
}
