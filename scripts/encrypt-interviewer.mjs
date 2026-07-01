#!/usr/bin/env node
// Encrypts interviewer.src.html (plaintext answer key) into a self-contained,
// password-protected interviewer.html. AES-256-GCM with a PBKDF2-derived key.
//
// The output holds ONLY ciphertext + a browser decryptor, so it is safe to
// publish on a public GitHub Pages site. The plaintext source must never be
// committed (see .gitignore).
//
// Usage:
//   INTERVIEWER_PASSWORD='your-passphrase' node scripts/encrypt-interviewer.mjs
//
// In CI the passphrase comes from the INTERVIEWER_PASSWORD GitHub Actions secret.

import { readFile, writeFile } from 'node:fs/promises';
import { webcrypto as crypto } from 'node:crypto';

// Encrypt any source -> output pair. Defaults to the finance-tracker interviewer page.
//   node scripts/encrypt-interviewer.mjs [src] [out]
//   node scripts/encrypt-interviewer.mjs review-key.src.html review-key.html
const SRC = process.argv[2] || 'interviewer.src.html';
const OUT = process.argv[3] || 'interviewer.html';
const ITER = 200_000; // PBKDF2 iterations — brute-force cost knob

const password = process.env.INTERVIEWER_PASSWORD;
if (!password) {
  console.error('ERROR: set INTERVIEWER_PASSWORD. Refusing to encrypt with an empty password.');
  process.exit(1);
}

const enc = new TextEncoder();
const plaintext = await readFile(SRC, 'utf8');

const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));

const baseKey = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey(
  { name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
  baseKey,
  { name: 'AES-GCM', length: 256 },
  false,
  ['encrypt'],
);
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintext)));

const b64 = (u8) => Buffer.from(u8).toString('base64');

// Self-contained decryptor. Built by concatenation so the embedded browser JS
// never collides with template-literal syntax.
const page = [
  '<!DOCTYPE html>',
  '<html lang="en"><head><meta charset="UTF-8">',
  '<meta name="robots" content="noindex,nofollow">',
  '<title>Interviewer — Locked</title>',
  '<style>',
  '  body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;',
  '    background:#fafafa;color:#1a1a1a;display:flex;min-height:100vh;margin:0;',
  '    align-items:center;justify-content:center}',
  '  .gate{max-width:380px;padding:2rem;text-align:center}',
  '  h1{color:#2b6cb0;font-size:1.3rem}',
  '  input{width:100%;padding:.6rem;font-size:1rem;border:1px solid #ccc;border-radius:6px;margin:.5rem 0}',
  '  button{background:#2b6cb0;color:#fff;border:0;padding:.6rem 1.2rem;border-radius:6px;font-size:1rem;cursor:pointer}',
  '  .err{color:#c53030;min-height:1.2em;font-size:.9rem}',
  '</style></head><body>',
  '<div class="gate">',
  '  <h1>🔒 Interviewer material</h1>',
  '  <p>Enter the interview passphrase.</p>',
  '  <input type="password" id="pw" autofocus placeholder="Passphrase" autocomplete="off">',
  '  <button id="go" type="button">Unlock</button>',
  '  <p class="err" id="err"></p>',
  '</div>',
  '<script>',
  'var SALT="' + b64(salt) + '";',
  'var IV="' + b64(iv) + '";',
  'var CT="' + b64(ct) + '";',
  'var ITER=' + ITER + ';',
  'var b64d=function(s){return Uint8Array.from(atob(s),function(c){return c.charCodeAt(0);});};',
  'async function unlock(pw){',
  '  var e=new TextEncoder();',
  '  var bk=await crypto.subtle.importKey("raw",e.encode(pw),"PBKDF2",false,["deriveKey"]);',
  '  var k=await crypto.subtle.deriveKey({name:"PBKDF2",salt:b64d(SALT),iterations:ITER,hash:"SHA-256"},bk,{name:"AES-GCM",length:256},false,["decrypt"]);',
  '  var pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:b64d(IV)},k,b64d(CT));',
  '  return new TextDecoder().decode(pt);',
  '}',
  'var go=document.getElementById("go"),pw=document.getElementById("pw"),err=document.getElementById("err");',
  'go.onclick=async function(){',
  '  err.textContent="Decrypting…";',
  '  try{var html=await unlock(pw.value);document.open();document.write(html);document.close();}',
  '  catch(x){err.textContent="Wrong passphrase.";}',
  '};',
  'pw.addEventListener("keydown",function(ev){if(ev.key==="Enter")go.click();});',
  '<\/script>',
  '</body></html>',
  '',
].join('\n');

await writeFile(OUT, page);
console.log('Wrote ' + OUT + ' (' + ct.length + ' bytes ciphertext, ' + ITER + ' PBKDF2 iters).');
