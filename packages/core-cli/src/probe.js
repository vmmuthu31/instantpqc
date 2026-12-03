import tls from 'node:tls';

/**
 * Probes a live TLS endpoint (host[:port]) to inspect TLS version, cipher,
 * ephemeral key exchange group (e.g., X25519MLKEM768), and PQC readiness.
 */
export async function probeTlsEndpoint(hostArg, options = {}) {
  const timeoutMs = typeof options === 'number' ? options : (options.timeoutMs ?? 5000);
  const fuzzDowngrade = typeof options === 'object' ? Boolean(options.fuzzDowngrade) : false;
  const [host, portStr] = hostArg.split(':');
  const port = portStr ? Number(portStr) : 443;

  const primary = await new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host,
        port,
        servername: host,
        minVersion: 'TLSv1.2',
        ecdhCurve: 'X25519MLKEM768:X25519:prime256v1:secp384r1',
        rejectUnauthorized: false
      },
      () => {
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        const ephemeralKey = socket.getEphemeralKeyInfo ? socket.getEphemeralKeyInfo() : {};
        const cert = socket.getPeerCertificate ? socket.getPeerCertificate() : {};

        const keyExchangeName = ephemeralKey?.name || 'unknown';
        const pqcActive =
          typeof keyExchangeName === 'string' &&
          (keyExchangeName.toUpperCase().includes('MLKEM') ||
            keyExchangeName.toUpperCase().includes('KYBER'));

        const result = {
          host,
          port,
          protocol,
          cipher: cipher?.name || 'unknown',
          ephemeralKeyExchange: keyExchangeName,
          ephemeralKeyBits: ephemeralKey?.size || null,
          pqcHybridActive: pqcActive,
          tls13Enabled: protocol === 'TLSv1.3',
          certificateSubject: cert?.subject?.CN || null,
          certificateValidTo: cert?.valid_to || null,
          status: pqcActive
            ? 'PQC_HYBRID_ACTIVE'
            : protocol === 'TLSv1.3'
            ? 'TLS13_CLASSICAL_ONLY'
            : 'LEGACY_TLS'
        };

        socket.end();
        resolve(result);
      }
    );

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      reject(new Error(`TLS probe timed out after ${timeoutMs}ms for ${host}:${port}`));
    });

    socket.on('error', (err) => {
      reject(err);
    });
  });

  if (!fuzzDowngrade) {
    return primary;
  }

  // DAST Anti-Downgrade Fuzzing: attempt legacy TLS 1.2 classical-only handshake
  const downgradeAccepted = await new Promise((resolve) => {
    const sock = tls.connect(
      {
        host,
        port,
        servername: host,
        minVersion: 'TLSv1.2',
        maxVersion: 'TLSv1.2',
        ecdhCurve: 'prime256v1',
        rejectUnauthorized: false
      },
      () => {
        sock.end();
        resolve(true);
      }
    );
    sock.setTimeout(timeoutMs, () => {
      sock.destroy();
      resolve(false);
    });
    sock.on('error', () => resolve(false));
  });

  return {
    ...primary,
    dastAntiDowngrade: {
      legacyTls12Accepted: downgradeAccepted,
      antiDowngradeEnforced: !downgradeAccepted
    }
  };
}
