// ── A file and its name ──────────────────────────────────────────────────────
// A file is encrypted together with its name and type, so the server knows
// neither. They come first, as JSON filled up with spaces to a fixed size: the
// size of the ciphertext then doesn't tell how long the name is.
// The CLI packs files the same way (internal/cryptox/file.go in blink-cli).
const HEADER_BYTES = 1024;

export async function packFile(file) {
  const header = new TextEncoder().encode(JSON.stringify({
    name: file.name,
    type: file.type || 'application/octet-stream',
  }));
  if (header.length > HEADER_BYTES) throw new RangeError('The file name is too long.');
  const packed = new Uint8Array(HEADER_BYTES + file.size).fill(0x20, 0, HEADER_BYTES);
  packed.set(header);
  packed.set(new Uint8Array(await file.arrayBuffer()), HEADER_BYTES);
  return packed;
}

export function unpackFile(packed) {
  const { name, type } = JSON.parse(new TextDecoder().decode(packed.subarray(0, HEADER_BYTES)));
  return { name, type, bytes: packed.subarray(HEADER_BYTES) };
}
