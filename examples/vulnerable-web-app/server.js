import crypto from 'node:crypto';
import https from 'node:https';

// Classical RSA key generation (quantum-vulnerable)
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048
});

// Classical ECDH key exchange (quantum-vulnerable)
const ecdh = crypto.createECDH('prime256v1');
ecdh.generateKeys();

// Legacy hash & AES-128
const tokenHash = crypto.createHash('md5').update('session').digest('hex');
const algo = 'aes-128-gcm';

export function startServer(options) {
  return https.createServer(options, (req, res) => {
    res.end(JSON.stringify({ status: 'ok', tokenHash, algo, hasKey: !!publicKey }));
  });
}
