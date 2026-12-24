// Checks the published packages with a reader of its own; shares no code with build-crx.js.
// Rules: components/crx_file/crx3.proto and crx_verifier.cc in the Chromium source.
const assert = require('node:assert');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const zlib = require('node:zlib');

const repo = path.join(__dirname, '..');
const read = (name) => fs.readFileSync(path.join(repo, name));
const id = read('extension/extension-id.txt').toString();
const manifest = JSON.parse(read('extension/manifest.json'));

/** Protobuf message with only length-delimited fields: { number: [Buffer, ...] }. */
function message(bytes) {
  const fields = {};
  let at = 0;
  const varint = () => {
    let value = 0;
    for (let shift = 0; ; shift += 7) {
      const byte = bytes[at++];
      assert.ok(byte !== undefined && shift < 28, 'bad varint');
      value += (byte & 0x7f) * 2 ** shift;
      if (byte < 0x80) return value;
    }
  };
  while (at < bytes.length) {
    const tag = varint();
    assert.strictEqual(tag & 7, 2, 'wire type');
    const length = varint();
    assert.ok(at + length <= bytes.length, 'field runs past the end');
    (fields[tag >>> 3] ??= []).push(bytes.subarray(at, (at += length)));
  }
  return fields;
}

const toId = (bytes) => [...bytes].map((b) => 'abcdefghijklmnop'[b >> 4] + 'abcdefghijklmnop'[b & 15]).join('');

/** Returns the ID and the ZIP, or throws. */
function verifyCrx(crx) {
  assert.strictEqual(crx.toString('latin1', 0, 4), 'Cr24', 'magic number');
  assert.strictEqual(crx.readUInt32LE(4), 3, 'CRX version');
  const archiveAt = 12 + crx.readUInt32LE(8);
  const header = message(crx.subarray(12, archiveAt));
  const archive = crx.subarray(archiveAt);
  const [signedData] = header[10000];
  const crxId = message(signedData)[1][0];
  assert.strictEqual(crxId.length, 16);
  assert.strictEqual(header[2].length, 1, 'RSA proofs');
  const { 1: [publicKey], 2: [signature] } = message(header[2][0]);
  const keyHash = crypto.createHash('sha256').update(publicKey).digest();
  assert.strictEqual(toId(keyHash.subarray(0, 16)), toId(crxId), 'ID belongs to the key');

  const size = Buffer.alloc(4);
  size.writeUInt32LE(signedData.length);
  const verifier = crypto.createVerify('RSA-SHA256');
  for (const part of ['CRX3 SignedData\x00', size, signedData, archive]) verifier.update(part);
  assert.ok(verifier.verify({ key: publicKey, format: 'der', type: 'spki' }, signature), 'signature');
  return { id: toId(crxId), archive };
}

/** Files of a ZIP, found through its central directory: { name: Buffer }. */
function unzip(data) {
  const end = data.lastIndexOf('PK\x05\x06', undefined, 'latin1');
  assert.ok(end >= 0, 'end of ZIP');
  const files = {};
  let at = data.readUInt32LE(end + 16);
  for (let left = data.readUInt16LE(end + 10); left > 0; left--) {
    assert.strictEqual(data.toString('latin1', at, at + 4), 'PK\x01\x02');
    const nameLength = data.readUInt16LE(at + 28);
    const name = data.toString('utf8', at + 46, at + 46 + nameLength);
    const local = data.readUInt32LE(at + 42);
    assert.strictEqual(data.toString('latin1', local, local + 4), 'PK\x03\x04');
    assert.strictEqual(data.toString('utf8', local + 30, local + 30 + data.readUInt16LE(local + 26)), name);
    const start = local + 30 + data.readUInt16LE(local + 26) + data.readUInt16LE(local + 28);
    const packed = data.subarray(start, start + data.readUInt32LE(at + 20));
    const content = data.readUInt16LE(at + 10) === 8 ? zlib.inflateRawSync(packed) : packed;
    assert.strictEqual(zlib.crc32(content), data.readUInt32LE(at + 16), `checksum of ${name}`);
    files[name] = content;
    at += 46 + nameLength + data.readUInt16LE(at + 30) + data.readUInt16LE(at + 32);
  }
  assert.strictEqual(at, end, 'central directory size');
  return files;
}

function assertSourceFiles(files) {
  const names = ['background.js', 'icon128.png', 'icon16.png', 'icon48.png', 'manifest.json', 'popup.html', 'popup.js'];
  // Mozilla adds META-INF when it signs the .xpi.
  assert.deepStrictEqual(Object.keys(files).filter((n) => !n.startsWith('META-INF/')).sort(), names);
  for (const name of names.filter((n) => n !== 'manifest.json')) {
    const text = (data) => data.toString('latin1').replace(/\r\n/g, '\n');
    assert.strictEqual(text(files[name]), text(read(`extension/${name}`)), `${name} differs: run build-crx.js again`);
  }
}

test('the .crx is a valid CRX3 with our ID and the current files', () => {
  const crx = read('dashboard/shalomkarr-filter.crx');
  const result = verifyCrx(crx);
  assert.strictEqual(result.id, id);
  const files = unzip(result.archive);
  assertSourceFiles(files);
  assert.deepStrictEqual(JSON.parse(files['manifest.json']), manifest);

  const changed = Buffer.from(crx);
  changed[changed.length - 30] ^= 1;
  assert.throws(() => verifyCrx(changed), /signature/);
});

test('the .xpi has the current files and a Firefox manifest', () => {
  const files = unzip(read('dashboard/shalomkarr-filter.xpi'));
  assertSourceFiles(files);
  const { update_url, ...expected } = manifest;
  expected.background = { scripts: ['background.js'] };
  assert.deepStrictEqual(JSON.parse(files['manifest.json']), expected);
});

test('updates.xml and the installer use the same ID and version', () => {
  const updates = read('dashboard/updates.xml').toString();
  assert.ok(updates.includes(`appid='${id}'`));
  assert.ok(updates.includes(`version='${manifest.version}'`));
  assert.ok(read('installer/src/main.rs').toString().includes(`const EXTENSION_ID: &str = "${id}";`));
});

test('the packer never changes the key or the ID by accident', () => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'crx-test-'));
  const run = (...args) => {
    const env = { ...process.env, EXTENSION_KEY: '' };
    return spawnSync(process.execPath, [path.join(__dirname, 'build-crx.js'), ...args], { env, encoding: 'utf8' });
  };
  try {
    const missing = path.join(folder, 'missing.pem');
    assert.match(run().stderr, /Give the signing key/);
    assert.match(run(missing).stderr, /No signing key/);
    assert.ok(!fs.existsSync(missing));

    const other = path.join(folder, 'other.pem');
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    fs.writeFileSync(other, pem);
    assert.match(run(other).stderr, /not the one in extension-id\.txt/);
    assert.match(run(other, '--new-key').stderr, /EEXIST/);
    assert.strictEqual(fs.readFileSync(other, 'utf8'), pem);
    assert.strictEqual(read('extension/extension-id.txt').toString(), id);
  } finally {
    fs.rmSync(folder, { recursive: true });
  }
});
