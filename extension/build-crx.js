#!/usr/bin/env node
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const EXT_DIR = path.join(__dirname);
const KEY_FILE = path.join(EXT_DIR, 'key.pem');
const CRX_FILE = path.join(__dirname, '..', 'dashboard', 'shalomkarr-filter.crx');
const XPI_FILE = path.join(__dirname, '..', 'dashboard', 'shalomkarr-filter.xpi');
const UPDATES_FILE = path.join(__dirname, '..', 'dashboard', 'updates.xml');
const ID_FILE = path.join(EXT_DIR, 'extension-id.txt');
const UPDATE_URL = 'https://filter.shalomkarr.com/updates.xml';
const CRX_URL = 'https://filter.shalomkarr.com/shalomkarr-filter.crx';

function generateKey() {
  if (fs.existsSync(KEY_FILE)) {
    console.log('Using existing key.pem');
    return fs.readFileSync(KEY_FILE, 'utf8');
  }
  console.log('Generating new RSA key pair...');
  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  fs.writeFileSync(KEY_FILE, privateKey);
  console.log('Saved key.pem');
  return privateKey;
}

function getPublicKeyDer(pemKey) {
  const privateKey = crypto.createPrivateKey(pemKey);
  const publicKey = crypto.createPublicKey(privateKey);
  return publicKey.export({ type: 'spki', format: 'der' });
}

function computeExtensionId(publicKeyDer) {
  const hash = crypto.createHash('sha256').update(publicKeyDer).digest();
  const first16 = hash.subarray(0, 16);
  return Array.from(first16)
    .map((b) => String.fromCharCode(97 + (b & 0x0f)) + String.fromCharCode(97 + ((b >> 4) & 0x0f)))
    .join('')
    .slice(0, 32);
}

function createZip(dir, files) {
  const entries = [];
  const centralDir = [];
  let offset = 0;

  for (const file of files) {
    const filePath = path.join(dir, file);
    if (!fs.existsSync(filePath)) continue;
    const data = fs.readFileSync(filePath);
    const crc = crc32(data);
    const nameBytes = Buffer.from(file, 'utf8');

    // Local file header
    const localHeader = Buffer.alloc(30 + nameBytes.length);
    localHeader.writeUInt32LE(0x04034b50, 0); // signature
    localHeader.writeUInt16LE(20, 4); // version needed
    localHeader.writeUInt16LE(0, 6); // flags
    localHeader.writeUInt16LE(0, 8); // compression (store)
    localHeader.writeUInt16LE(0, 10); // mod time
    localHeader.writeUInt16LE(0, 12); // mod date
    localHeader.writeUInt32LE(crc, 14); // crc32
    localHeader.writeUInt32LE(data.length, 18); // compressed size
    localHeader.writeUInt32LE(data.length, 22); // uncompressed size
    localHeader.writeUInt16LE(nameBytes.length, 26); // name length
    localHeader.writeUInt16LE(0, 28); // extra length
    nameBytes.copy(localHeader, 30);

    // Central directory entry
    const cdEntry = Buffer.alloc(46 + nameBytes.length);
    cdEntry.writeUInt32LE(0x02014b50, 0); // signature
    cdEntry.writeUInt16LE(20, 4); // version made by
    cdEntry.writeUInt16LE(20, 6); // version needed
    cdEntry.writeUInt16LE(0, 8); // flags
    cdEntry.writeUInt16LE(0, 10); // compression
    cdEntry.writeUInt16LE(0, 12); // mod time
    cdEntry.writeUInt16LE(0, 14); // mod date
    cdEntry.writeUInt32LE(crc, 16); // crc32
    cdEntry.writeUInt32LE(data.length, 20); // compressed size
    cdEntry.writeUInt32LE(data.length, 24); // uncompressed size
    cdEntry.writeUInt16LE(nameBytes.length, 28); // name length
    cdEntry.writeUInt16LE(0, 30); // extra length
    cdEntry.writeUInt16LE(0, 32); // comment length
    cdEntry.writeUInt16LE(0, 34); // disk start
    cdEntry.writeUInt16LE(0, 36); // internal attrs
    cdEntry.writeUInt32LE(0, 38); // external attrs
    cdEntry.writeUInt32LE(offset, 42); // local header offset
    nameBytes.copy(cdEntry, 46);

    entries.push(Buffer.concat([localHeader, data]));
    centralDir.push(cdEntry);
    offset += localHeader.length + data.length;
  }

  const cdOffset = offset;
  const cdSize = centralDir.reduce((s, b) => s + b.length, 0);

  // End of central directory
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // signature
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // cd disk
  eocd.writeUInt16LE(centralDir.length, 8); // entries on disk
  eocd.writeUInt16LE(centralDir.length, 10); // total entries
  eocd.writeUInt32LE(cdSize, 12); // cd size
  eocd.writeUInt32LE(cdOffset, 16); // cd offset
  eocd.writeUInt16LE(0, 20); // comment length

  return Buffer.concat([...entries, ...centralDir, eocd]);
}

function createZipWithRename(dir, files, renames) {
  const entries = [];
  const centralDir = [];
  let offset = 0;

  for (const file of files) {
    const filePath = path.join(dir, file);
    if (!fs.existsSync(filePath)) continue;
    const data = fs.readFileSync(filePath);
    const crc = crc32(data);
    const archiveName = renames[file] || file;
    const nameBytes = Buffer.from(archiveName, 'utf8');

    const localHeader = Buffer.alloc(30 + nameBytes.length);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(0, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(data.length, 18);
    localHeader.writeUInt32LE(data.length, 22);
    localHeader.writeUInt16LE(nameBytes.length, 26);
    localHeader.writeUInt16LE(0, 28);
    nameBytes.copy(localHeader, 30);

    const cdEntry = Buffer.alloc(46 + nameBytes.length);
    cdEntry.writeUInt32LE(0x02014b50, 0);
    cdEntry.writeUInt16LE(20, 4);
    cdEntry.writeUInt16LE(20, 6);
    cdEntry.writeUInt16LE(0, 8);
    cdEntry.writeUInt16LE(0, 10);
    cdEntry.writeUInt16LE(0, 12);
    cdEntry.writeUInt16LE(0, 14);
    cdEntry.writeUInt32LE(crc, 16);
    cdEntry.writeUInt32LE(data.length, 20);
    cdEntry.writeUInt32LE(data.length, 24);
    cdEntry.writeUInt16LE(nameBytes.length, 28);
    cdEntry.writeUInt16LE(0, 30);
    cdEntry.writeUInt16LE(0, 32);
    cdEntry.writeUInt16LE(0, 34);
    cdEntry.writeUInt16LE(0, 36);
    cdEntry.writeUInt32LE(0, 38);
    cdEntry.writeUInt32LE(offset, 42);
    nameBytes.copy(cdEntry, 46);

    entries.push(Buffer.concat([localHeader, data]));
    centralDir.push(cdEntry);
    offset += localHeader.length + data.length;
  }

  const cdOffset = offset;
  const cdSize = centralDir.reduce((s, b) => s + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(centralDir.length, 8);
  eocd.writeUInt16LE(centralDir.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(cdOffset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...entries, ...centralDir, eocd]);
}

function crc32(data) {
  let crc = 0xffffffff;
  const table = [];
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[i] = c;
  }
  for (let i = 0; i < data.length; i++) crc = table[(crc ^ data[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function buildCrx3(zipData, pemKey) {
  const privateKey = crypto.createPrivateKey(pemKey);
  const publicKeyDer = getPublicKeyDer(pemKey);

  // CRX3 uses a protobuf-encoded header
  // Simplified: we use the CRX2 format which Chrome still accepts
  const signature = crypto.sign('sha1', zipData, privateKey);

  const magic = Buffer.from('Cr24');
  const version = Buffer.alloc(4);
  version.writeUInt32LE(2); // CRX2 format version
  const pubKeyLen = Buffer.alloc(4);
  pubKeyLen.writeUInt32LE(publicKeyDer.length);
  const sigLen = Buffer.alloc(4);
  sigLen.writeUInt32LE(signature.length);

  return Buffer.concat([magic, version, pubKeyLen, sigLen, publicKeyDer, signature, zipData]);
}

function main() {
  const pemKey = generateKey();
  const publicKeyDer = getPublicKeyDer(pemKey);
  const extensionId = computeExtensionId(publicKeyDer);

  console.log(`Extension ID: ${extensionId}`);
  fs.writeFileSync(ID_FILE, extensionId);

  // Update manifest with the computed key
  const manifestPath = path.join(EXT_DIR, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  manifest.update_url = UPDATE_URL;
  // Don't add the key to the manifest — Chrome computes ID from the CRX signing key

  // Write updated manifest (with update_url)
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');

  // Build zip of extension files
  const extFiles = ['manifest.json', 'background.js', 'popup.html', 'popup.js', 'icon16.png', 'icon48.png', 'icon128.png'];
  const zipData = createZip(EXT_DIR, extFiles);

  // Build CRX (for Chrome, Edge, Brave, Vivaldi, Opera)
  const crxData = buildCrx3(zipData, pemKey);
  fs.writeFileSync(CRX_FILE, crxData);
  console.log(`CRX written to ${CRX_FILE} (${crxData.length} bytes)`);

  // Build XPI (for Firefox, Zen) — a ZIP with a Firefox-compatible manifest
  const firefoxManifest = JSON.parse(JSON.stringify(manifest));
  delete firefoxManifest.update_url;
  firefoxManifest.background = { scripts: ['background.js'] };
  const xpiManifestPath = path.join(EXT_DIR, '_xpi_manifest.json');
  fs.writeFileSync(xpiManifestPath, JSON.stringify(firefoxManifest, null, 2) + '\n');
  const xpiFiles = ['_xpi_manifest.json', 'background.js', 'popup.html', 'popup.js', 'icon16.png', 'icon48.png', 'icon128.png'];
  const xpiData = createZipWithRename(EXT_DIR, xpiFiles, { '_xpi_manifest.json': 'manifest.json' });
  fs.writeFileSync(XPI_FILE, xpiData);
  fs.unlinkSync(xpiManifestPath);
  console.log(`XPI written to ${XPI_FILE} (${xpiData.length} bytes)`);

  // Write updates.xml
  const version = manifest.version;
  const updatesXml = `<?xml version='1.0' encoding='UTF-8'?>
<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>
  <app appid='${extensionId}'>
    <updatecheck codebase='${CRX_URL}' version='${version}' />
  </app>
</gupdate>
`;
  fs.writeFileSync(UPDATES_FILE, updatesXml);
  console.log(`Updates XML written to ${UPDATES_FILE}`);

  // Write the force-install string for the registry
  const forceInstall = `${extensionId};${UPDATE_URL}`;
  console.log(`\nForce-install registry value (Chromium): ${forceInstall}`);
  console.log('Firefox ExtensionSettings install_url: https://filter.shalomkarr.com/shalomkarr-filter.xpi');
  console.log('\nBrowsers covered:');
  console.log('  Chrome, Edge, Brave, Vivaldi, Opera — CRX via ExtensionInstallForcelist');
  console.log('  Firefox, Zen — XPI via ExtensionSettings policy');
}

main();
