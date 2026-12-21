import { writeFile } from 'node:fs/promises';

const { subtle } = globalThis.crypto;
const issuer = 'https://issuer.example';
const tenant = 'tenant-vector';
const audience = 'https://resource.example';
const client = 'client-vector';
const nonce = 'nonce-vector';
const claims = { iss: issuer, sub: 'user-vector', tenant_id: tenant, iat: 1735689600,
  nbf: 1735689600, exp: 2051222400, jti: 'jti-vector', client_id: client };
const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const jwks = { keys: [] };
const tokens = {};
for (const [alg, curve, hash] of [
  ['ML-DSA-65', undefined, undefined], ['ES256', 'P-256', 'SHA-256'],
  ['ES384', 'P-384', 'SHA-384'],
]) {
  const kid = `vector-${alg}`;
  const pair = await subtle.generateKey(curve ? { name: 'ECDSA', namedCurve: curve } : alg,
    true, ['sign', 'verify']);
  jwks.keys.push({ ...await subtle.exportKey('jwk', pair.publicKey), kid, alg, use: 'sig' });
  async function jwt(typ, payload) {
    const input = `${encode({ alg, kid, typ })}.${encode(payload)}`;
    const signature = await subtle.sign(curve ? { name: 'ECDSA', hash } : alg,
      pair.privateKey, Buffer.from(input));
    return `${input}.${Buffer.from(signature).toString('base64url')}`;
  }
  tokens[`${alg}-access`] = await jwt('at+jwt', { ...claims, aud: audience });
  tokens[`${alg}-id`] = await jwt('JWT', { ...claims, aud: client, nonce });
}
await writeFile(new URL('./vectors.json', import.meta.url),
  `${JSON.stringify({ issuer, tenant, audience, client, nonce, jwks, tokens }, null, 2)}\n`);
