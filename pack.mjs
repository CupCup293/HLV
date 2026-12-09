import { webcrypto } from 'node:crypto';
import { mkdir, open, writeFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { createInterface } from 'node:readline/promises';

const input = createInterface({ input: process.stdin, output: process.stdout });
const password = await input.question('Пароль каталога: ');
input.close();
if (!password) throw new Error('Введите непустой пароль.');

const salt = webcrypto.getRandomValues(new Uint8Array(16));
const encoder = new TextEncoder();
const keyMaterial = await webcrypto.subtle.importKey(
  'raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']
);
const key = await webcrypto.subtle.deriveKey(
  { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 },
  keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
);
const encode = (data) => Buffer.from(data).toString('base64');
const batch = Buffer.from(webcrypto.getRandomValues(new Uint8Array(16))).toString('hex');
const docs = new URL('./docs/', import.meta.url);
const root = new URL('./', import.meta.url);
const folder = 'payload/' + batch + '/';
const paths = process.argv.slice(2);
const files = [];
const chunkSize = 32 * 1024 * 1024;

if (paths.length) await mkdir(new URL(folder, root), { recursive: true });

let partNumber = 0;
for (const path of paths) {
  const file = await open(path, 'r');
  const parts = [];
  try {
    const { size } = await file.stat();
    let bytesRead = 0;
    for await (const chunk of file.createReadStream({ highWaterMark: chunkSize, autoClose: false })) {
      const part = folder + (++partNumber) + '.bin';
      const iv = webcrypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await webcrypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: encoder.encode(part) }, key, chunk
      );
      await writeFile(new URL(part, root), [iv, new Uint8Array(ciphertext)]);
      parts.push(part);
      bytesRead += chunk.byteLength;
    }
    if (bytesRead !== size) throw new Error('Размер файла изменился при чтении: ' + path);
    files.push({ name: basename(path), size, parts });
  } finally {
    await file.close();
  }
}

const iv = webcrypto.getRandomValues(new Uint8Array(12));
const ciphertext = await webcrypto.subtle.encrypt(
  { name: 'AES-GCM', iv }, key, encoder.encode(JSON.stringify(files))
);
const catalog = { salt: encode(salt), iv: encode(iv), ciphertext: encode(ciphertext) };
await writeFile(new URL('catalog.js', docs), 'globalThis.encryptedCatalog = ' + JSON.stringify(catalog) + ';\n');
console.log(files.length + ' файлов, ' + partNumber + ' зашифрованных частей.');
