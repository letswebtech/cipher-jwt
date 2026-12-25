#!/usr/bin/env node
const crypto = require('node:crypto');
const fs = require('node:fs');

const args = process.argv.slice(2);
const type = (args[0] || 'rsa').toLowerCase();
const out = args[1] || '.';

try { fs.mkdirSync(out, { recursive: true }); } catch (e) { /* ignore */ }

function write(name, data) {
  fs.writeFileSync(`${out}/${name}`, data);
  console.log('wrote', `${out}/${name}`);
}

if (type === 'rsa') {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  write('private.pem', privateKey.export({ type: 'pkcs8', format: 'pem' }));
  write('public.pem', publicKey.export({ type: 'spki', format: 'pem' }));
} else if (type === 'ec') {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  write('private.pem', privateKey.export({ type: 'pkcs8', format: 'pem' }));
  write('public.pem', publicKey.export({ type: 'spki', format: 'pem' }));
} else if (type === 'ed25519') {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  write('private.pem', privateKey.export({ type: 'pkcs8', format: 'pem' }));
  write('public.pem', publicKey.export({ type: 'spki', format: 'pem' }));
} else {
  console.error('Unknown type. Use rsa, ec, or ed25519.');
  process.exit(1);
}