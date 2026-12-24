#!/usr/bin/env node
// Usage: node extension/build-crx.js <key.pem>   (or set EXTENSION_KEY)
// The key decides the extension ID, so a missing or different key is an error. Only --new-key makes one.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const DASHBOARD = path.join(__dirname, '..', 'dashboard');
const ID_FILE = path.join(__dirname, 'extension-id.txt');
const SITE = 'https://filter.shalomkarr.com';
const FILES = ['background.js', 'popup.html', 'popup.js', 'icon16.png', 'icon48.png', 'icon128.png'];

function fail(message) {
  console.error(message);
  process.exit(1);
}

function loadKey(keyFile, create) {
  if (!keyFile) fail('Give the signing key: node build-crx.js <key.pem>, or set EXTENSION_KEY.');
  if (create) {
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    // wx: never overwrites a key.
    fs.writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { flag: 'wx', mode: 0o600 });
    return privateKey;
  }
  if (!fs.existsSync(keyFile)) fail(`No signing key at ${keyFile}. A new key means a new extension ID; --new-key makes one.`);
  return crypto.createPrivateKey(fs.readFileSync(keyFile));
}

function zip(entries) {
  const locals = [];
  const central = [];
  let offset = 0;
  for (const [name, data] of entries) {
    // The 26 bytes that the local header and the central directory share. Stored, dated 1980-01-01.
    const shared = Buffer.alloc(26);
    shared.writeUInt16LE(20, 0); // version needed
    shared.writeUInt16LE(0x21, 8); // date
    shared.writeUInt32LE(zlib.crc32(data), 10);
    shared.writeUInt32LE(data.length, 14); // compressed size
    shared.writeUInt32LE(data.length, 18); // size
    shared.writeUInt16LE(name.length, 22);

    const local = Buffer.concat([Buffer.from('PK\x03\x04'), shared, Buffer.from(name), data]);
    const rest = Buffer.alloc(14);
    rest.writeUInt32LE(offset, 10);
    central.push(Buffer.concat([Buffer.from('PK\x01\x02\x14\x00'), shared, rest, Buffer.from(name)]));
    locals.push(local);
    offset += local.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.write('PK\x05\x06');
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, end]);
}

function uint32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
}

/** One length-delimited protobuf field. */
function field(number, data) {
  const varint = (n) => (n < 128 ? [n] : [(n & 127) | 128, ...varint(n >>> 7)]);
  return Buffer.concat([Buffer.from([...varint((number << 3) | 2), ...varint(data.length)]), data]);
}

const publicKeyOf = (key) => crypto.createPublicKey(key).export({ type: 'spki', format: 'der' });
const crxIdOf = (key) => crypto.createHash('sha256').update(publicKeyOf(key)).digest().subarray(0, 16);

/** Format: components/crx_file/crx3.proto in the Chromium source. */
function buildCrx3(zipData, key) {
  const signedData = field(1, crxIdOf(key)); // SignedData.crx_id
  const signature = crypto.sign(
    'sha256',
    Buffer.concat([Buffer.from('CRX3 SignedData\0'), uint32(signedData.length), signedData, zipData]),
    key,
  );
  const proof = Buffer.concat([field(1, publicKeyOf(key)), field(2, signature)]); // AsymmetricKeyProof
  const header = Buffer.concat([field(2, proof), field(10000, signedData)]); // sha256_with_rsa, signed_header_data
  return Buffer.concat([Buffer.from('Cr24'), uint32(3), uint32(header.length), header, zipData]);
}

function main() {
  const args = process.argv.slice(2);
  const create = args.includes('--new-key');
  const key = loadKey(args.find((a) => !a.startsWith('--')) || process.env.EXTENSION_KEY, create);

  // Each hex digit becomes a letter from a to p.
  const id = crxIdOf(key).toString('hex').replace(/./g, (digit) => String.fromCharCode(97 + parseInt(digit, 16)));
  if (!create && id !== fs.readFileSync(ID_FILE, 'utf8').trim()) {
    fail(`This key gives the ID ${id}, not the one in extension-id.txt. Nothing was written.`);
  }
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'manifest.json'), 'utf8'));
  const files = FILES.map((name) => {
    const data = fs.readFileSync(path.join(__dirname, name));
    // Git on Windows may check text out with CRLF; the package must not depend on that.
    return [name, name.endsWith('.png') ? data : Buffer.from(data.toString().replace(/\r\n/g, '\n'))];
  });
  const pack = (m) => zip([['manifest.json', Buffer.from(JSON.stringify(m, null, 2) + '\n')], ...files]);

  const { update_url, ...firefox } = manifest;
  firefox.background = { scripts: ['background.js'] };

  fs.writeFileSync(ID_FILE, id);
  fs.writeFileSync(path.join(DASHBOARD, 'shalomkarr-filter.crx'), buildCrx3(pack(manifest), key));
  // Not signed by Mozilla: release versions of Firefox refuse it.
  fs.writeFileSync(path.join(DASHBOARD, 'shalomkarr-filter.xpi'), pack(firefox));
  fs.writeFileSync(path.join(DASHBOARD, 'updates.xml'), `<?xml version='1.0' encoding='UTF-8'?>
<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>
  <app appid='${id}'>
    <updatecheck codebase='${SITE}/shalomkarr-filter.crx' version='${manifest.version}' />
  </app>
</gupdate>
`);
  console.log(`Extension ID ${id}, version ${manifest.version}`);
}

main();
