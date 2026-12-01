#!/usr/bin/env node
/**
 * FamilyTOTP: local TOTP enrollment helper for a family key store.
 *
 * Creates and rotates TOTP secrets in private/keys.json, a flat JSON map of
 * member name to secret, and renders one enrollment QR code PNG per member
 * as private/<name>.png. The store starts with the two members Mom and Dad;
 * more members are enrolled with 'add'. Everything stays on this machine:
 * no network access, no cloud sync, no printed secrets.
 *
 * Requires Node.js (>= 18) with the locally installed qrcode package.
 */

'use strict';

const { randomBytes } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const process = require('node:process');
const qrcode = require('qrcode');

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
// Member names become file names (<name>.png) and JSON map keys. One
// lowercase ASCII word, 1-32 characters, starting with a letter, so a name
// can never carry path separators, quotes, or shell metacharacters.
const MEMBER_NAME = /^[a-z][a-z0-9_-]{0,31}$/;
// Windows reserves these base names on every directory, with or without an
// extension, so <name>.png could not be created or addressed reliably there.
const WINDOWS_RESERVED = new Set(
  ['con', 'prn', 'aux', 'nul'].concat(
    Array.from({ length: 9 }, (unused, index) => `com${index + 1}`),
    Array.from({ length: 9 }, (unused, index) => `lpt${index + 1}`)
  )
);

/** User-facing failure. Message must never contain secret material. */
class AppError extends Error {}

function isMemberName(name) {
  return typeof name === 'string' && MEMBER_NAME.test(name) && !WINDOWS_RESERVED.has(name);
}

function validateName(name) {
  /** Check a member name supplied on the command line.

  The name is never echoed back: output must not carry entry names, so the
  error states the rule instead of repeating the rejected value.
  */
  if (!isMemberName(name)) {
    throw new AppError(
      'invalid member name: use 1-32 lowercase ASCII letters, digits, ' +
        "'_' or '-', starting with a letter, and not a name reserved on " +
        'Windows.'
    );
  }
}

function newKey() {
  /** Generate an independent 160-bit secret as canonical Base32.

  Each of 32 random bytes contributes its low 5 bits. 256 is an exact
  multiple of 32, so every symbol is uniformly distributed and independent:
  the 32 symbols carry the full 160 bits, and no encoder is needed.
  */
  return Array.from(randomBytes(SECRET_BYTES), (byte) => KEY_ALPHABET[byte & 31]).join('');
}

function newKeyDistinct(existing) {
  /** Generate a key that differs from every key already in the store. */
  const taken = new Set(Object.values(existing));
  let key;
  do {
    key = newKey();
  } while (taken.has(key));
  return key;
}

function canonicalize(raw) {
  /** Return a stored secret in canonical Base32 form.

  Canonical form is uppercase A-Z2-7, no padding, 32 characters; the
  documented harmless edits (whitespace, hyphens, lowercase) are tolerated.
  Matching 32 allowed symbols already proves 160 bits, so a decode step
  would add nothing. The message never names the member: an entry name is
  file content and may itself be secret.
  */
  if (typeof raw !== 'string') {
    throw new AppError(
      `${KEYS_FILE} holds a key that is not a string ` +
        '(expected 32 characters of A-Z and 2-7).'
    );
  }
  const value = raw
    .replace(/[\s-]/g, '')
    .toUpperCase()
    .replace(/=+$/, '');
  if (!CANONICAL_KEY.test(value)) {
    throw new AppError(
      `${KEYS_FILE} holds a key that is not a valid canonical Base32 ` +
        'secret (expected 32 characters of A-Z and 2-7).'
    );
  }
  return value;
}

function loadKeys() {
  /** Read and validate the whole store: every entry is a member.

  The store is a flat JSON object mapping each member's name to that
  member's secret; there is no separate schema or migration step. Error
  text never quotes file content, so malformed JSON, invalid entry names,
  or invalid values cannot leak through stderr.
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
      `${KEYS_FILE} must contain a JSON object mapping member names to key strings.`
    );
  }
  const keys = {};
  const invalidNames = [];
  for (const name of Object.keys(data)) {
    if (!isMemberName(name)) {
      invalidNames.push(name);
      continue;
    }
    keys[name] = canonicalize(data[name]);
  }
  if (invalidNames.length > 0) {
    // Report only the count: an entry name is file content and may itself
    // be a secret value.
    throw new AppError(
      `${KEYS_FILE} has ${invalidNames.length} ` +
        `entr${invalidNames.length === 1 ? 'y' : 'ies'} whose name is not a ` +
        'valid member name (1-32 lowercase ASCII letters, digits, \'_\' or ' +
        "'-', starting with a letter, and not a Windows reserved name). " +
        'Entry names are not shown here because file contents may be secret.'
    );
  }
  const seen = new Set();
  for (const value of Object.values(keys)) {
    if (seen.has(value)) {
      throw new AppError(
        `${KEYS_FILE} holds the same key for more than one member; every ` +
          "member's key must be distinct. Edit one of the repeated values by " +
          'hand, or delete the file and run \'node family-totp.js init\' ' +
          'again (that destroys all keys and every member must be re-enrolled).'
      );
    }
    seen.add(value);
  }
  return { keys };
}

function serializeKeys(keys) {
  /** Serialize every member's key in canonical form.

  The store is strict JSON, so editing by hand means replacing one of the
  quoted string values. Rotation and add rewrite the file in this format,
  preserving every member.
  */
  return Buffer.from(`${JSON.stringify(keys, null, 2)}\n`, 'utf8');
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
  const dad = newKeyDistinct({ mom });
  writeNew(
    KEYS_FILE,
    serializeKeys({ mom, dad }),
    `${KEYS_FILE} already exists; refusing to overwrite it. Delete it by ` +
      'hand only if you intend to destroy all keys.'
  );
  console.log(`Wrote ${KEYS_FILE}${isOwnerOnly(KEYS_FILE) ? ' (owner-only permissions)' : ''}.`);
  console.log("Next: 'node family-totp.js qr mom' and 'node family-totp.js qr dad'.");
}

async function cmdQr(member) {
  const { keys } = loadKeys();
  if (!Object.hasOwn(keys, member)) {
    throw new AppError(
      `${KEYS_FILE} has no member with that name. Enroll one first with ` +
        "'node family-totp.js add' using the same name."
    );
  }
  const target = path.join(PRIVATE_DIR, `${member}.png`);
  // Only this member's PNG is created or replaced; every other member's PNG
  // and keys.json are never touched. The PNG is rendered fully in memory,
  // then written through the atomic helper. The file name carries the
  // member's name, so the success text points at the directory instead.
  const png = await qrcode.toBuffer(otpauthUri(member, keys[member]), QR_OPTIONS);
  writeAtomic(target, png);
  console.log(
    `Wrote this member's enrollment QR code in ${PRIVATE_DIR}. Scan it ` +
      'with your authenticator app to enroll them.'
  );
}

async function updateStore(member, update) {
  /** Apply a keys.json change under the lock that spans read-modify-write.

  Without the lock, two updates started together both read the old file and
  both rewrite it, so one reports success while its new key is silently
  lost. 'add' and 'rotate' share this lock.
  */
  writeNew(
    LOCK_FILE,
    '',
    `another keys.json update appears to be in progress (${LOCK_FILE} ` +
      'exists). If no other \'node family-totp.js add\' or \'rotate\' command ' +
      `is running, the previous one was interrupted: delete ${LOCK_FILE} and ` +
      'run this command again.'
  );
  try {
    const { keys } = loadKeys();
    update(keys);
    writeAtomic(KEYS_FILE, serializeKeys(keys));
  } finally {
    try {
      fs.unlinkSync(LOCK_FILE);
    } catch {
      // Already gone; nothing to release.
    }
  }
}

function requireStore() {
  /** Fail before taking the lock when there is no store to update.

  'add' and 'rotate' only operate on an existing store; without this check
  the lock-file creation would fail first and report the missing private/
  directory as a permissions problem.
  */
  if (!fs.existsSync(KEYS_FILE)) {
    throw new AppError(`${KEYS_FILE} not found. Run 'node family-totp.js init' first.`);
  }
}

async function cmdAdd(member) {
  requireStore();
  await updateStore(member, (keys) => {
    if (Object.hasOwn(keys, member)) {
      throw new AppError(
        `${KEYS_FILE} already has a member with that name; run 'node ` +
          "family-totp.js rotate' with the same name instead if you want a new key."
      );
    }
    keys[member] = newKeyDistinct(keys);
  });
  console.log(`Added the new member to ${KEYS_FILE}. Every existing member's key was not changed.`);
  console.log('Enroll the new member now:');
  console.log('  node family-totp.js qr <name>');
}

async function cmdRotate(member) {
  requireStore();
  await updateStore(member, (keys) => {
    if (!Object.hasOwn(keys, member)) {
      throw new AppError(
        `${KEYS_FILE} has no member with that name. Enroll one first with ` +
          "'node family-totp.js add' using the same name."
      );
    }
    keys[member] = newKeyDistinct(keys);
  });
  console.log(`Rotated that member's key in ${KEYS_FILE}. Re-enroll them now:`);
  console.log('  node family-totp.js qr <name>');
  console.log("Every other member's key was not changed.");
}

function usage() {
  return (
    'Usage:\n' +
    '  node family-totp.js init\n' +
    '  node family-totp.js add <name>\n' +
    '  node family-totp.js qr <name>\n' +
    '  node family-totp.js rotate <name>\n' +
    "Names are 1-32 lowercase ASCII letters, digits, '_' or '-', starting " +
    'with a letter.'
  );
}

async function main(argv) {
  const [command, name] = argv;
  if (command === 'init' && argv.length === 1) {
    return cmdInit();
  }
  if ((command === 'add' || command === 'qr' || command === 'rotate') && argv.length === 2) {
    validateName(name);
    if (command === 'add') {
      return cmdAdd(name);
    }
    return command === 'qr' ? cmdQr(name) : cmdRotate(name);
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
