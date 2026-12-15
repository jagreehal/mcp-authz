import { base64url, calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT } from 'jose';
import type { JWK } from 'jose';
import { PROXY } from './proxy-fixture';

/** A client's DPoP key pair, and its thumbprint for the token's `cnf.jkt`. */
export type Key = { privateKey: CryptoKey; jwk: JWK; jkt: string };

export async function newKey(): Promise<Key> {
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const jwk = await exportJWK(publicKey);

  return { privateKey, jwk, jkt: await calculateJwkThumbprint(jwk) };
}

async function ath(accessToken: string): Promise<string> {
  return base64url.encode(
    new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(accessToken))),
  );
}

/** A proof for one request, signed by `key`. */
export async function proof(
  key: Key,
  accessToken: string,
  claims: { htu?: string; jti?: string } = {},
): Promise<string> {
  return new SignJWT({
    htm: 'POST',
    htu: claims.htu ?? PROXY.href,
    jti: claims.jti ?? crypto.randomUUID(),
    ath: await ath(accessToken),
  })
    .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: key.jwk })
    .setIssuedAt()
    .sign(key.privateKey);
}
