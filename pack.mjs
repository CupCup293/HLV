import { webcrypto } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { createInterface } from 'node:readline/promises';

const input = createInterface({ input: process.stdin, output: process.stdout });
const password = await input.question('Пароль каталога: ');
input.close();
if (!password) throw new Error('Введите непустой пароль.');

const files = await Promise.all(process.argv.slice(2).map(async (path) => ({
  name: basename(path),
  contents: (await readFile(path)).toString('base64'),
})));

const salt = webcrypto.getRandomValues(new Uint8Array(16));
const iv = webcrypto.getRandomValues(new Uint8Array(12));
const encoder = new TextEncoder();
const keyMaterial = await webcrypto.subtle.importKey(
  'raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']
);
const key = await webcrypto.subtle.deriveKey(
  { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 },
  keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
);
const ciphertext = await webcrypto.subtle.encrypt(
  { name: 'AES-GCM', iv }, key, encoder.encode(JSON.stringify(files))
);

const encode = (data) => Buffer.from(data).toString('base64');
const catalog = { salt: encode(salt), iv: encode(iv), ciphertext: encode(ciphertext) };
await writeFile(new URL('./docs/catalog.js', import.meta.url), 'globalThis.encryptedCatalog = ' + JSON.stringify(catalog) + ';\n');
