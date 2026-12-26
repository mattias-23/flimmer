// Copies the browser libraries from node_modules into public/. Runs during the Docker build and on npm install.
import { copyFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
const N = new URL('./node_modules/', import.meta.url), P = new URL('./public/', import.meta.url), F = new URL('@vladmandic/face-api/', N), o = {};
if (existsSync(F) && existsSync(P)) {
  copyFileSync(new URL('dist/face-api.js', F), new URL('face-api.js', P)); copyFileSync(new URL('qrcode-generator/qrcode.js', N), new URL('qrcode.js', P));
  for (const n of ['tiny_face_detector_model', 'face_landmark_68_tiny_model']) { o[n + '-weights_manifest.json'] = JSON.parse(readFileSync(new URL('model/' + n + '-weights_manifest.json', F))); o[n + '.bin'] = readFileSync(new URL('model/' + n + '.bin', F)).toString('base64'); }
  writeFileSync(new URL('faces.js', P), 'window.FACE_WEIGHTS=' + JSON.stringify(o) + ';\n');
}
