const fs = require('node:fs');
const { createHash } = require('node:crypto');

fs.mkdirSync('dist/pwa', { recursive: true });
fs.copyFileSync('index.html', 'dist/index.html');
fs.cpSync('login-photos', 'dist/login-photos', { recursive: true });
fs.copyFileSync('pwa/manifest.webmanifest', 'dist/manifest.webmanifest');
fs.copyFileSync('pwa/offline.html', 'dist/pwa/offline.html');
fs.copyFileSync('pwa/headers', 'dist/_headers');

const icons = JSON.parse(fs.readFileSync('pwa/icons.json', 'utf8'));
const version = createHash('sha256').update(fs.readFileSync('pwa/offline.html'));
for (const [name, encoded] of Object.entries(icons)) {
  const icon = Buffer.from(encoded, 'base64');
  fs.writeFileSync('dist/pwa/' + name, icon);
  version.update(icon);
}
const worker = fs.readFileSync('pwa/sw.js', 'utf8');
version.update(worker);
fs.writeFileSync('dist/sw.js', worker.replace('__PWA_REVISION__', version.digest('hex').slice(0, 16)));
