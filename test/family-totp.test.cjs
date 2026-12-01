'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { PNG } = require('pngjs');
const jsQR = require('jsqr');

const cli = path.resolve(__dirname, '..', 'family-totp.js');
const momKey = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const dadKey = 'KRSXG5DSNFXGOIDUKRSXG5DSNFXGOIDU';

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'family-totp-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return {
    dir,
    file: (name) => path.join(dir, 'private', name),
    run: (...args) => {
      const result = spawnSync(process.execPath, [cli, ...args], { cwd: dir, encoding: 'utf8' });
      assert.ifError(result.error);
      return result;
    },
  };
}

function success(result) {
  assert.equal(result.status, 0, `CLI failed: ${result.stderr}`);
}

function keys(f) {
  return JSON.parse(fs.readFileSync(f.file('keys.json'), 'utf8'));
}

function putKeys(f, value) {
  fs.mkdirSync(path.join(f.dir, 'private'), { recursive: true });
  fs.writeFileSync(f.file('keys.json'), JSON.stringify(value));
}

function qrUri(file) {
  const png = PNG.sync.read(fs.readFileSync(file));
  const image = new Uint8ClampedArray(png.data);
  const decoded = jsQR(image, png.width, png.height);
  assert.ok(decoded, 'PNG must contain a scannable QR code');
  return new URL(decoded.data);
}

function checkUri(uri, parent, secret) {
  assert.equal(uri.protocol, 'otpauth:');
  assert.equal(uri.hostname, 'totp');
  assert.equal(decodeURIComponent(uri.pathname.slice(1)), `Family Call:${parent}`);
  assert.equal(uri.searchParams.get('secret'), secret);
  assert.equal(uri.searchParams.get('issuer'), 'Family Call');
  assert.equal(uri.searchParams.get('algorithm') || 'SHA1', 'SHA1');
  assert.equal(uri.searchParams.get('digits') || '6', '6');
  assert.equal(uri.searchParams.get('period') || '30', '30');
}

function noSecrets(result, ...secrets) {
  for (const secret of secrets) {
    assert.ok(!`${result.stdout}\n${result.stderr}`.includes(secret), 'CLI output must not contain a key');
  }
}

function noNamesOrSecrets(result, ...values) {
  for (const value of values) {
    assert.ok(!`${result.stdout}\n${result.stderr}`.includes(value), 'CLI output must not expose an entry name or key');
  }
}

test('adding a member preserves legacy keys and produces an independent scannable enrollment', (t) => {
  const f = fixture(t);
  putKeys(f, { mom: momKey, dad: dadKey });
  success(f.run('qr', 'mom'));
  success(f.run('qr', 'dad'));
  const momPng = fs.readFileSync(f.file('mom.png'));
  const dadPng = fs.readFileSync(f.file('dad.png'));
  const added = f.run('add', 'alice');
  success(added);
  const stored = keys(f);
  assert.deepEqual(Object.keys(stored).sort(), ['alice', 'dad', 'mom']);
  assert.equal(stored.mom, momKey);
  assert.equal(stored.dad, dadKey);
  assert.match(stored.alice, /^[A-Z2-7]{32}$/);
  assert.equal(new Set(Object.values(stored)).size, 3);
  noNamesOrSecrets(added, 'alice', momKey, dadKey, stored.alice);
  const before = fs.readFileSync(f.file('keys.json'));
  const qr = f.run('qr', 'alice');
  success(qr);
  checkUri(qrUri(f.file('alice.png')), 'Alice', stored.alice);
  assert.deepEqual(fs.readFileSync(f.file('keys.json')), before);
  assert.deepEqual(fs.readFileSync(f.file('mom.png')), momPng);
  assert.deepEqual(fs.readFileSync(f.file('dad.png')), dadPng);
  noNamesOrSecrets(qr, 'alice', momKey, dadKey, stored.alice);
  const rotate = f.run('rotate', 'alice');
  success(rotate);
  const rotated = keys(f);
  assert.equal(rotated.mom, momKey);
  assert.equal(rotated.dad, dadKey);
  assert.notEqual(rotated.alice, stored.alice);
  assert.match(rotated.alice, /^[A-Z2-7]{32}$/);
  assert.equal(new Set(Object.values(rotated)).size, 3);
  assert.deepEqual(fs.readFileSync(f.file('mom.png')), momPng);
  assert.deepEqual(fs.readFileSync(f.file('dad.png')), dadPng);
  noNamesOrSecrets(rotate, 'alice', momKey, dadKey, stored.alice, rotated.alice);
  const nextQr = f.run('qr', 'alice');
  success(nextQr);
  checkUri(qrUri(f.file('alice.png')), 'Alice', rotated.alice);
  noNamesOrSecrets(nextQr, 'alice', momKey, dadKey, stored.alice, rotated.alice);
});

test('duplicate, unknown and unsafe names are refused without changing the store', (t) => {
  const f = fixture(t);
  putKeys(f, { mom: momKey, dad: dadKey });
  const before = fs.readFileSync(f.file('keys.json'));
  const attempts = [
    ['add', 'mom'], ['qr', 'nobody'], ['rotate', 'nobody'],
    ...['../escape', 'A', '1name', 'a.b', 'a/b', 'a\\\\b', 'a'.repeat(33), 'con', 'aux', 'com1', 'lpt9'].map((name) => ['add', name]),
  ];
  for (const [command, name] of attempts) {
    const result = f.run(command, name);
    assert.notEqual(result.status, 0, `${command} must refuse invalid or unavailable name`);
    noNamesOrSecrets(result, ...(name.length >= 4 ? [name] : []), momKey, dadKey);
    assert.deepEqual(fs.readFileSync(f.file('keys.json')), before);
    assert.deepEqual(fs.readdirSync(path.join(f.dir, 'private')).sort(), ['keys.json']);
  }
});

test('lock prevents add and rotation without changing keys; removing it permits both', (t) => {
  const f = fixture(t);
  putKeys(f, { mom: momKey, dad: dadKey });
  const before = fs.readFileSync(f.file('keys.json'));
  fs.writeFileSync(f.file('keys.lock'), 'held');
  for (const [command, name] of [['add', 'alice'], ['rotate', 'mom']]) {
    const result = f.run(command, name);
    assert.notEqual(result.status, 0);
    noNamesOrSecrets(result, 'alice', momKey, dadKey);
    assert.deepEqual(fs.readFileSync(f.file('keys.json')), before);
    assert.equal(fs.readFileSync(f.file('keys.lock'), 'utf8'), 'held');
  }
  fs.unlinkSync(f.file('keys.lock'));
  success(f.run('add', 'alice'));
  success(f.run('rotate', 'mom'));
  assert.equal(fs.existsSync(f.file('keys.lock')), false);
});

test('duplicate secrets in any member are refused without leaking store contents', (t) => {
  const f = fixture(t);
  putKeys(f, { mom: momKey, dad: dadKey, alice: momKey });
  const before = fs.readFileSync(f.file('keys.json'));
  for (const args of [['qr', 'dad'], ['rotate', 'dad'], ['add', 'bob']]) {
    const result = f.run(...args);
    assert.notEqual(result.status, 0);
    noNamesOrSecrets(result, 'alice', 'bob', momKey, dadKey);
    assert.deepEqual(fs.readFileSync(f.file('keys.json')), before);
    assert.deepEqual(fs.readdirSync(path.join(f.dir, 'private')).sort(), ['keys.json']);
  }
});

for (const [command, name] of [['qr', 'charlie'], ['add', 'brenda'], ['rotate', 'charlie']]) {
  test(`singleton-array secret is rejected by ${command} without exposing or changing files`, (t) => {
    const f = fixture(t);
    putKeys(f, { charlie: [momKey], daphne: dadKey });
    const before = fs.readFileSync(f.file('keys.json'));
    const existing = Buffer.from('existing QR artifact');
    fs.writeFileSync(f.file('charlie.png'), existing);
    const result = f.run(command, name);
    assert.notEqual(result.status, 0, `${command} must reject a non-string secret`);
    noNamesOrSecrets(result, 'charlie', 'daphne', 'brenda', momKey, dadKey);
    assert.deepEqual(fs.readFileSync(f.file('keys.json')), before);
    assert.deepEqual(fs.readFileSync(f.file('charlie.png')), existing);
    assert.deepEqual(fs.readdirSync(path.join(f.dir, 'private')).sort(), ['charlie.png', 'keys.json']);
    assert.deepEqual(fs.readdirSync(f.dir).sort(), ['private']);
  });
}

test('new store and member files are owner-only on POSIX', { skip: process.platform === 'win32' }, (t) => {
  const f = fixture(t);
  success(f.run('init'));
  success(f.run('add', 'alice'));
  success(f.run('qr', 'alice'));
  assert.equal(fs.statSync(path.join(f.dir, 'private')).mode & 0o777, 0o700);
  assert.equal(fs.statSync(f.file('keys.json')).mode & 0o777, 0o600);
  assert.equal(fs.statSync(f.file('alice.png')).mode & 0o777, 0o600);
});

test('init creates independent keys and refuses to overwrite them', (t) => {
  const f = fixture(t);
  const first = f.run('init');
  success(first);
  const before = fs.readFileSync(f.file('keys.json'));
  const stored = keys(f);
  assert.deepEqual(Object.keys(stored).sort(), ['dad', 'mom']);
  for (const name of ['mom', 'dad']) assert.match(stored[name], /^[A-Z2-7]{32}$/);
  assert.notEqual(stored.mom, stored.dad);
  noSecrets(first, stored.mom, stored.dad);
  const second = f.run('init');
  assert.notEqual(second.status, 0);
  assert.deepEqual(fs.readFileSync(f.file('keys.json')), before);
  noSecrets(second, stored.mom, stored.dad);
});

test('manually edited independent keys produce separately scannable TOTP artifacts', (t) => {
  const f = fixture(t);
  putKeys(f, { mom: momKey, dad: dadKey });
  const before = fs.readFileSync(f.file('keys.json'));
  const mom = f.run('qr', 'mom');
  success(mom);
  assert.equal(fs.existsSync(f.file('dad.png')), false);
  checkUri(qrUri(f.file('mom.png')), 'Mom', momKey);
  const momPng = fs.readFileSync(f.file('mom.png'));
  const dad = f.run('qr', 'dad');
  success(dad);
  checkUri(qrUri(f.file('dad.png')), 'Dad', dadKey);
  assert.deepEqual(fs.readFileSync(f.file('mom.png')), momPng);
  assert.deepEqual(fs.readFileSync(f.file('keys.json')), before);
  noSecrets(mom, momKey, dadKey);
  noSecrets(dad, momKey, dadKey);
  assert.deepEqual(fs.readdirSync(path.join(f.dir, 'private')).sort(), ['dad.png', 'keys.json', 'mom.png']);
});

for (const parent of ['mom', 'dad']) {
  test(`rotate ${parent} changes only that key and its new QR`, (t) => {
    const f = fixture(t);
    putKeys(f, { mom: momKey, dad: dadKey });
    const other = parent === 'mom' ? 'dad' : 'mom';
    success(f.run('qr', other));
    const otherPng = fs.readFileSync(f.file(`${other}.png`));
    const result = f.run('rotate', parent);
    success(result);
    const after = keys(f);
    assert.notEqual(after[parent], parent === 'mom' ? momKey : dadKey);
    assert.match(after[parent], /^[A-Z2-7]{32}$/);
    assert.equal(after[other], other === 'mom' ? momKey : dadKey);
    noSecrets(result, momKey, dadKey, after[parent]);
    const qr = f.run('qr', parent);
    success(qr);
    checkUri(qrUri(f.file(`${parent}.png`)), parent === 'mom' ? 'Mom' : 'Dad', after[parent]);
    assert.deepEqual(fs.readFileSync(f.file(`${other}.png`)), otherPng);
    noSecrets(qr, momKey, dadKey, after[parent]);
  });
}

test('invalid configuration is refused without exposing keys or changing files', (t) => {
  const f = fixture(t);
  const invalid = 'INVALID-SECRET-DO-NOT-LOG';
  putKeys(f, { mom: invalid, dad: dadKey });
  const before = fs.readFileSync(f.file('keys.json'));
  for (const args of [['qr', 'mom'], ['qr', 'dad'], ['rotate', 'mom'], ['rotate', 'dad']]) {
    const result = f.run(...args);
    assert.notEqual(result.status, 0, `${args.join(' ')} should reject invalid configuration`);
    noSecrets(result, invalid, dadKey);
    assert.deepEqual(fs.readFileSync(f.file('keys.json')), before);
    assert.equal(fs.existsSync(f.file('mom.png')), false);
    assert.equal(fs.existsSync(f.file('dad.png')), false);
  }
});
