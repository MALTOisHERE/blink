// ── Encryption ───────────────────────────────────────────────────────────────
// The browser's whole part in keeping a secret: the create page encrypts here,
// the view page decrypts here, and neither plaintext nor the full key K ever
// leaves it. K = K1 XOR K2: K1 goes in the link's fragment, K2 to the server,
// and neither half alone can decrypt.

// Loop-based base64 — avoids stack overflow from spread on large arrays
export function toB64(bytes) {
  let str = '';
  for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
  return btoa(str);
}

export function fromB64(str) {
  return Uint8Array.from(atob(str), c => c.charCodeAt(0));
}

function xor(a, b) {
  return a.map((byte, i) => byte ^ b[i]);
}

// SHA-256(K1), sent to the server instead of K1 itself: at creation, and again
// at reveal to prove the visitor holds the real K1. A hash can't be reversed,
// so the server compares the two without ever seeing K1.
export async function hashK1(k1) {
  return toB64(new Uint8Array(await crypto.subtle.digest('SHA-256', k1)));
}

export async function encrypt(bytes) {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv  = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes);
  const rawKey     = new Uint8Array(await crypto.subtle.exportKey('raw', key));
  const k1 = crypto.getRandomValues(new Uint8Array(32));
  return {
    ciphertext: toB64(new Uint8Array(ciphertext)),
    iv:         toB64(iv),
    k1:         toB64(k1),
    k2:         toB64(xor(rawKey, k1)),
    k1Hash:     await hashK1(k1),
  };
}

export async function decrypt({ ciphertext, iv, k2 }, k1) {
  const key = await crypto.subtle.importKey('raw', xor(k1, fromB64(k2)), 'AES-GCM', false, ['decrypt']);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(iv) }, key, fromB64(ciphertext)));
}
