const ITERATIONS = 100000;
const KEY_LEN = 256;

function toAb(u: Uint8Array): ArrayBuffer {
  const c = new Uint8Array(u.byteLength);
  c.set(u);
  return c.buffer;
}

export async function deriveKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const passwordKey = await crypto.subtle.importKey(
    'raw',
    toAb(new TextEncoder().encode(passphrase)),
    { name: 'PBKDF2' },
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: toAb(salt), iterations: ITERATIONS, hash: 'SHA-256' },
    passwordKey,
    { name: 'AES-GCM', length: KEY_LEN },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptData(data: Uint8Array, passphrase: string): Promise<Uint8Array> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);
  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: toAb(iv) }, key, toAb(data)),
  );
  const combined = new Uint8Array(salt.length + iv.length + encrypted.length);
  combined.set(salt, 0);
  combined.set(iv, salt.length);
  combined.set(encrypted, salt.length + iv.length);
  return combined;
}

export async function decryptData(combinedData: Uint8Array, passphrase: string): Promise<Uint8Array> {
  if (combinedData.length < 28) {
    throw new Error('Encrypted payload is truncated (missing salt/IV).');
  }
  const salt = combinedData.slice(0, 16);
  const iv = combinedData.slice(16, 28);
  const ciphertext = combinedData.slice(28);
  const key = await deriveKey(passphrase, salt);
  try {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toAb(iv) },
      key,
      toAb(ciphertext),
    );
    return new Uint8Array(plain);
  } catch (err) {
    if (err instanceof Error && err.name === 'OperationError') {
      throw new Error('Incorrect passphrase or image payload was altered (e.g. JPEG re-compression).');
    }
    throw err;
  }
}
