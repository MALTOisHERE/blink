'use strict';

// ── Files in the data directory ──────────────────────────────────────────────
const fs   = require('node:fs');
const path = require('node:path');
const { logger } = require('./logger');

// Every persisted file under the data directory (secrets/rate-limit
// snapshots, stats) holds encrypted secret state, so both the directory and
// the files themselves are created non-world/group readable rather than
// left to the process umask. Each save goes through a temp-file-then-rename
// (see writeDataFile() below), so a file that predates this restriction
// gets corrected to 0600 the next time it's saved, not just on first creation.
const SENSITIVE_DIR_MODE  = 0o700;
const SENSITIVE_FILE_MODE = 0o600;

// The path to use for a file, with its directory in place.
function dataFile(configured, defaultName) {
  const file = configured || path.join(__dirname, '..', 'data', defaultName);
  try { fs.mkdirSync(path.dirname(file), { recursive: true, mode: SENSITIVE_DIR_MODE }); } catch {}
  return file;
}

function writeDataFile(file, text) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, text, { mode: SENSITIVE_FILE_MODE });
  fs.renameSync(tmp, file);
}

// Reads a graceful-restart snapshot and deletes it, whatever it holds: it should
// never linger on disk longer than the one restart it was written for. Null when
// there is none (a fresh start, or the last shutdown wasn't graceful).
function takeSnapshot(file, name) {
  let raw;
  try { raw = fs.readFileSync(file, 'utf8'); } catch { return null; }
  try { fs.unlinkSync(file); } catch {}
  try {
    return JSON.parse(raw);
  } catch (err) {
    logger.error({ err }, `${name} snapshot was corrupt, discarding it`);
    return null;
  }
}

module.exports = { dataFile, writeDataFile, takeSnapshot };
