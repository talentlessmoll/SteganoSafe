/**
 * Web Crypto API Utilities
 */

const ITERATIONS = 100000;
const KEY_LEN = 256;

export async function deriveKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const passwordKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: ITERATIONS,
      hash: 'SHA-256',
    },
    passwordKey,
    { name: 'AES-GCM', length: KEY_LEN },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptData(
  data: Uint8Array,
  passphrase: string
): Promise<Uint8Array> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);
  
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    data
  );

  const ciphertext = new Uint8Array(encrypted);
  
  // Combine [Salt (16) + IV (12) + Ciphertext]
  const combined = new Uint8Array(salt.length + iv.length + ciphertext.length);
  combined.set(salt, 0);
  combined.set(iv, salt.length);
  combined.set(ciphertext, salt.length + iv.length);
  
  return combined;
}

export async function decryptData(
  combinedData: Uint8Array,
  passphrase: string
): Promise<Uint8Array> {
  if (combinedData.length < 28) {
    console.error('Data Length failure: Encrypted data is too short to contain Salt and IV.');
    throw new Error('Data Length failure: Corrupted or incomplete data.');
  }

  const salt = combinedData.slice(0, 16);
  const iv = combinedData.slice(16, 28);
  const ciphertext = combinedData.slice(28);

  const key = await deriveKey(passphrase, salt);
  
  try {
    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      ciphertext
    );
    return new Uint8Array(decrypted);
  } catch (err: any) {
    if (err.name === 'OperationError') {
      console.error('MAC check failure: Incorrect password or tampered data.');
      throw new Error('MAC check failure: Incorrect password.');
    }
    console.error('Decryption failure:', err);
    throw err;
  }
}
