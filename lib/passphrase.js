'use strict';

const crypto = require('node:crypto');

// scrypt is slow on purpose: a leaked snapshot must not make guessing cheap.
function hashPassphrase(passphrase, salt) {
  return crypto.scryptSync(passphrase, salt, 32);
}

module.exports = { hashPassphrase };
