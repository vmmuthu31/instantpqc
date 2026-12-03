import tls from 'node:tls';

/**
 * Probes a live TLS endpoint (host[:port]) to inspect TLS version, cipher,
 * ephemeral key exchange group (e.g., X25519MLKEM768), and PQC readiness.
 */
export function probeTlsEndpoint(hostArg, timeoutMs = 5000) {
  const [host, portStr] = hostArg.split(':');
  const port = portStr ? Number(portStr) : 443;

  return new Promise((resolve, reject) => {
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
}
