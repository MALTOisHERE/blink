'use strict';

// Shapes shared by everything that reads an id or a key from outside.
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const B64_RE  = /^[A-Za-z0-9+/]+=*$/;
// 32 bytes → exactly 44 base-64 chars. That is an AES-256 key half (K2), and a
// SHA-256 digest too (K1's hash, sent at both creation and reveal - K1 itself
// never crosses the network).
const KEY_B64_LEN = 44;

module.exports = { UUID_RE, B64_RE, KEY_B64_LEN };
