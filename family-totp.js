#!/usr/bin/env node
/**
 * FamilyTOTP: local TOTP enrollment helper for two family key stores (Mom, Dad).
 *
 * Creates and rotates TOTP secrets in private/keys.json and renders enrollment
 * QR codes as private/mom.png / private/dad.png. Everything stays on this
 * machine: no network access, no cloud sync, no printed secrets.
 *
 * Requires Node.js (>= 18) with the locally installed qrcode package.
 */

'use strict';

const { randomBytes } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const process = require('node:process');
const qrcode = require('qrcode');

const MEMBERS = ['mom', 'dad'];
const PRIVATE_DIR = 'private';
const KEYS_FILE = path.join(PRIVATE_DIR, 'keys.json');
const LOCK_FILE = path.join(PRIVATE_DIR, 'keys.lock');
const KEY_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
// 32 symbols x 5 bits = 160 bits: the canonical unpadded form of a 20-byte key.
const CANONICAL_KEY = /^[A-Z2-7]{32}$/;
const SECRET_BYTES = 32;
const ISSUER = 'Family Call';
const OTP_PARAMETERS = { algorithm: 'SHA1', digits: 6, period: 30 };
const QR_OPTIONS = { errorCorrectionLevel: 'h', margin: 4, scale: 8 };
const OWNER_ONLY = { mode: 0o600, flag: 'wx' };

/** User-facing failure. Message must never contain secret material. */
class AppError extends Error {}

function newKey() {
  /** Generate an independent 160-bit secret as canonical Base32.

  Each of 32 random bytes contributes its low 5 bits. 256 is an exact
  multiple of 32, so every symbol is uniformly distributed and independent:
  the 32 symbols carry the full 160 bits, and no encoder is needed.
  */
  return Array.from(randomBytes(SECRET_BYTES), (byte) => KEY_ALPHABET[byte & 31]).join('');
}

function canonicalize(member, raw) {
  /** Return the member's secret in canonical Base32 form.

  Canonical form is uppercase A-Z2-7, no padding, 32 characters; the
  documented harmless edits (whitespace, hyphens, lowercase) are tolerated.
  Matching 32 allowed symbols already proves 160 bits, so a decode step
  would add nothing.
  */
  const value = String(raw)
    .replace(/[\s-]/g, '')
    .toUpperCase()
    .replace(/=+$/, '');
  if (!CANONICAL_KEY.test(value)) {
    throw new AppError(
      `${member} key in ${KEYS_FILE} is not a valid canonical Base32 ` +
        'secret (expected 32 characters of A-Z and 2-7).'
    );
  }
  return value;
}

function loadKeys() {
  /** Read and validate both secrets, plus the verified keys object.

  Error text never quotes file content, so malformed JSON, secret-shaped
  entry names, or invalid values cannot leak through stderr.
  */
  if (!fs.existsSync(KEYS_FILE)) {
    throw new AppError(`${KEYS_FILE} not found. Run 'node family-totp.js init' first.`);
  }
  let data;
  try {
    data = JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8'));
  } catch {
    throw new AppError(
      `${KEYS_FILE} is not valid JSON. Fix it by hand or delete the file and ` +
        "run 'node family-totp.js init' again (deleting it destroys the existing keys)."
    );
  }
  if (data === null || typeof data !== 'object' || Array.isArray(data)) {
    throw new AppError(
      `${KEYS_FILE} must contain a JSON object with a 'mom' and a 'dad' string entry.`
    );
  }
  const keys = {};
  for (const member of MEMBERS) {
    if (typeof data[member] !== 'string') {
      throw new AppError(`${KEYS_FILE} has no '${member}' string entry.`);
    }
    keys[member] = canonicalize(member, data[member]);
  }
  if (keys.mom === keys.dad) {
    throw new AppError(
      'mom and dad keys must be distinct; edit one value by hand, or delete ' +
        "the file and run 'node family-totp.js init' again (that destroys both " +
        'keys and both must be re-enrolled).'
    );
  }
  // Report only how many entries are unsupported: an entry name is file
  // content and may itself be a secret value.
  const unsupported = Object.keys(data).filter((name) => !MEMBERS.includes(name)).length;
  return { keys, unsupported };
}

function serializeKeys(keys) {
  /** Serialize exactly the two supported keys in canonical form.

  The store is strict JSON, so editing by hand means replacing one of the
  two quoted string values. Rotation rewrites the file in this format, so
  extra JSON entries are not preserved.
  */
  return Buffer.from(`${JSON.stringify({ mom: keys.mom, dad: keys.dad }, null, 2)}\n`, 'utf8');
}

function writeNew(file, data, existsMessage) {
  /** Create file only if it does not exist, owner-readable only.

  Exclusive creation closes the check-then-create window: when another
  process creates the file first, this fails instead of replacing data.
  */
  try {
    fs.writeFileSync(file, data, OWNER_ONLY);
  } catch (error) {
    if (error.code === 'EEXIST') {
      throw new AppError(existsMessage);
    }
    throw error;
  }
}

function writeAtomic(file, data) {
  /** Write bytes so readers see either the old file or the new file.

  The temp file sits in the destination directory (same volume, so the
  rename is atomic where the platform guarantees it) and is owner-readable
  from creation, so the secret bytes are never readable by anyone else.
  It uses a fixed name rather than a per-process one: an interrupted run
  leaves secret bytes on disk, and the next run reclaims that path instead
  of accumulating leftovers under random names.
  */
  const temporary = path.join(path.dirname(file), `.${path.basename(file)}.tmp`);
  try {
    for (let attempt = 0; ; attempt += 1) {
      try {
        fs.writeFileSync(temporary, data, OWNER_ONLY);
        break;
      } catch (error) {
        if (error.code !== 'EEXIST' || attempt > 0) {
          throw error;
        }
        try {
          fs.unlinkSync(temporary);
        } catch {
          // Another writer reclaimed or renamed it first.
        }
      }
    }
    fs.renameSync(temporary, file);
  } catch (error) {
    try {
      fs.unlinkSync(temporary);
    } catch {
      // The temp file may never have been created.
    }
    throw error;
  }
}

function isOwnerOnly(file) {
  /** Whether the on-disk file is observed to be owner-readable only.

  Measured rather than assumed, so success text never claims more than the
  filesystem actually enforces.
  */
  try {
    return (fs.statSync(file).mode & 0o077) === 0;
  } catch {
    return false;
  }
}

function otpauthUri(member, secret) {
  const label = `${ISSUER}:${member.charAt(0).toUpperCase()}${member.slice(1)}`;
  const query = Object.entries(OTP_PARAMETERS)
    .map(([name, value]) => `${name}=${value}`)
    .join('&');
  return (
    `otpauth://totp/${encodeURIComponent(label)}` +
    `?secret=${secret}&issuer=${encodeURIComponent(ISSUER)}&${query}`
  );
}

async function cmdInit() {
  fs.mkdirSync(PRIVATE_DIR, { recursive: true, mode: 0o700 });
  try {
    // The mode above only applies when the directory is created here, so a
    // pre-existing private/ is narrowed too. Best effort: not every platform
    // enforces POSIX modes.
    fs.chmodSync(PRIVATE_DIR, 0o700);
  } catch {
    // Leave the directory's existing access controls alone.
  }
  const mom = newKey();
  let dad = newKey();
  while (dad === mom) {
    dad = newKey();
  }
  writeNew(
    KEYS_FILE,
    serializeKeys({ mom, dad }),
    `${KEYS_FILE} already exists; refusing to overwrite it. Delete it by ` +
      'hand only if you intend to destroy both keys.'
  );
  console.log(`Wrote ${KEYS_FILE}${isOwnerOnly(KEYS_FILE) ? ' (owner-only permissions)' : ''}.`);
  console.log("Next: 'node family-totp.js qr mom' and 'node family-totp.js qr dad'.");
}

async function cmdQr(member) {
  const { keys } = loadKeys();
  const target = path.join(PRIVATE_DIR, `${member}.png`);
  // Only this member's PNG is created or replaced; the sibling artifact and
  // keys.json are never touched. The PNG is rendered fully in memory, then
  // written through the atomic helper.
  const png = await qrcode.toBuffer(otpauthUri(member, keys[member]), QR_OPTIONS);
  writeAtomic(target, png);
  console.log(
    `Wrote ${target}. Scan it with your authenticator app to enroll ` +
      `${member.charAt(0).toUpperCase()}${member.slice(1)}.`
  );
}

async function cmdRotate(member) {
  if (!fs.existsSync(KEYS_FILE)) {
    throw new AppError(`${KEYS_FILE} not found. Run 'node family-totp.js init' first.`);
  }
  // The lock spans read-modify-write. Without it, two rotations started
  // together both read the old file and both rewrite it, so one reports
  // success while its new key is silently lost.
  writeNew(
    LOCK_FILE,
    '',
    `another rotation appears to be in progress (${LOCK_FILE} exists). If no ` +
      `other 'node family-totp.js rotate' command is running, the previous one ` +
      `was interrupted: delete ${LOCK_FILE} and run this command again.`
  );
  try {
    const { keys, unsupported } = loadKeys();
    if (unsupported > 0) {
      throw new AppError(
        `${KEYS_FILE} has ${unsupported} entr${unsupported === 1 ? 'y' : 'ies'} besides ` +
          "'mom' and 'dad'. Rotation rewrites the file in full, so edit it by hand to " +
          "hold only 'mom' and 'dad' first. Entry names are not shown here because " +
          'file contents may be secret.'
      );
    }
    keys[member] = newKey();
    writeAtomic(KEYS_FILE, serializeKeys(keys));
  } finally {
    try {
      fs.unlinkSync(LOCK_FILE);
    } catch {
      // Already gone; nothing to release.
    }
  }
  console.log(`Rotated ${member}'s key in ${KEYS_FILE}. Re-enroll ${member} now:`);
  console.log(`  node family-totp.js qr ${member}`);
  console.log("The other member's key was not changed.");
}

function usage() {
  return (
    'Usage:\n' +
    '  node family-totp.js init\n' +
    '  node family-totp.js qr mom|dad\n' +
    '  node family-totp.js rotate mom|dad'
  );
}

async function main(argv) {
  const [command, member] = argv;
  if (command === 'init') {
    return cmdInit();
  }
  if ((command === 'qr' || command === 'rotate') && MEMBERS.includes(member)) {
    return command === 'qr' ? cmdQr(member) : cmdRotate(member);
  }
  process.stderr.write(`error: ${usage()}\n`);
  process.exitCode = 1;
}

main(process.argv.slice(2)).catch((error) => {
  if (error instanceof AppError) {
    process.stderr.write(`error: ${error.message}\n`);
  } else if (error && (error.code === 'ENOENT' || error.code === 'EACCES')) {
    // Filesystem details (paths, permissions, ownership) are never echoed,
    // to avoid leaking structure around the secret store.
    process.stderr.write('error: could not write the private file (check permissions)\n');
  } else {
    process.stderr.write('error: unexpected failure\n');
  }
  process.exitCode = 1;
});
