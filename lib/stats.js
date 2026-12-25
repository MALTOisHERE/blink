'use strict';

// ── Statistics ───────────────────────────────────────────────────────────────
// Plain counters, incremented directly by whoever did the thing being counted
// and written to disk once a minute.
const fs = require('node:fs');
const { dataFile, writeDataFile } = require('./data-files');
const { logger } = require('./logger');

const STATS_FILE = dataFile(process.env.STATS_FILE, 'stats.json');

const stats = {
  secretsCreated:      0,
  secretsWithEmail:    0,
  emailsSent:          0,
  secretsRevealed:     0,
  secretsExpired:      0,
  secretsBruteForced:  0,
  otpFailures:         0,
};
try { Object.assign(stats, JSON.parse(fs.readFileSync(STATS_FILE, 'utf8'))); } catch {}

function saveStats() {
  try {
    writeDataFile(STATS_FILE, JSON.stringify(stats, null, 2));
  } catch (err) {
    logger.error({ err }, 'failed to persist stats file');
  }
}
setInterval(saveStats, 60_000).unref();

module.exports = { stats, saveStats };
