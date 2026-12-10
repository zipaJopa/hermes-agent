import path from 'node:path';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import pino from 'pino';
import { addTransactionCapability, DEFAULT_CONNECTION_CONFIG, encodeWAMessage, generateSignalPubKey, getNextPreKeys, useMultiFileAuthState } from '@whiskeysockets/baileys';

const logger = pino({ level: 'silent' });
const A_JID = '15550002222@s.whatsapp.net';
const B_JID = '15550001111:1@s.whatsapp.net';
const mk = async (me) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'probe-'));
  const { state } = await useMultiFileAuthState(dir);
  if (me) state.creds.me = { id: me };
  const keys = addTransactionCapability(state.keys, logger, DEFAULT_CONNECTION_CONFIG.transactionOpts);
  return { state, keys, repo: DEFAULT_CONNECTION_CONFIG.makeSignalRepository({ creds: state.creds, keys }, logger) };
};
const report = async (label, fn) => {
  try { const r = await fn(); console.log('PROBE', label, 'OK', typeof r === 'object' ? JSON.stringify({ type: r.type }) : ''); return r; }
  catch (e) { console.log('PROBE', label, 'ERR name=' + e?.name, 'code=' + e?.code, 'message=' + JSON.stringify(e?.message)); }
};
const data = () => encodeWAMessage({ conversation: 'hi' });
const A = await mk(A_JID), B = await mk(B_JID), C = await mk('15550003333:1@s.whatsapp.net');
const { preKeys } = await getNextPreKeys({ creds: B.state.creds, keys: B.keys }, 1);
const [[preKeyId, preKey]] = Object.entries(preKeys);
await A.repo.injectE2ESession({ jid: B_JID, session: {
  registrationId: B.state.creds.registrationId,
  identityKey: generateSignalPubKey(B.state.creds.signedIdentityKey.public),
  signedPreKey: { keyId: B.state.creds.signedPreKey.keyId, publicKey: generateSignalPubKey(B.state.creds.signedPreKey.keyPair.public), signature: B.state.creds.signedPreKey.signature },
  preKey: { keyId: Number(preKeyId), publicKey: generateSignalPubKey(preKey.public) },
} });
const m1 = await A.repo.encryptMessage({ jid: B_JID, data: data() });
console.log('PROBE m1 type', m1.type);
await report('B decrypts m1', () => B.repo.decryptMessage({ jid: A_JID, type: m1.type, ciphertext: m1.ciphertext }));
const r1 = await B.repo.encryptMessage({ jid: A_JID, data: data() });
console.log('PROBE reply type', r1.type);
await report('A decrypts reply', () => A.repo.decryptMessage({ jid: B_JID, type: r1.type, ciphertext: r1.ciphertext }));
const m3 = await A.repo.encryptMessage({ jid: B_JID, data: data() });
console.log('PROBE m3 type', m3.type);
await report('C (no session) decrypts m3 as msg', () => C.repo.decryptMessage({ jid: A_JID, type: 'msg', ciphertext: m3.ciphertext }));
await report('C (no session) decrypts m3 as pkmsg', () => C.repo.decryptMessage({ jid: A_JID, type: 'pkmsg', ciphertext: m3.ciphertext }));
const bad = Buffer.from(m3.ciphertext); bad[bad.length - 1] ^= 0xff;
await report('B decrypts m3 with flipped MAC byte', () => B.repo.decryptMessage({ jid: A_JID, type: 'msg', ciphertext: bad }));
const bad2 = Buffer.from(m3.ciphertext); bad2[Math.floor(bad2.length / 2)] ^= 0xff;
await report('B decrypts m3 with flipped body byte', () => B.repo.decryptMessage({ jid: A_JID, type: 'msg', ciphertext: bad2 }));
await report('B decrypts m3', () => B.repo.decryptMessage({ jid: A_JID, type: 'msg', ciphertext: m3.ciphertext }));
await report('B decrypts m3 again (duplicate)', () => B.repo.decryptMessage({ jid: A_JID, type: 'msg', ciphertext: m3.ciphertext }));
await report('B decrypts garbage msg', () => B.repo.decryptMessage({ jid: A_JID, type: 'msg', ciphertext: Buffer.from('not a whisper message') }));
await report('C decrypts garbage msg', () => C.repo.decryptMessage({ jid: A_JID, type: 'msg', ciphertext: Buffer.from('not a whisper message') }));
await report('B decrypts group skmsg without sender key', () => B.repo.decryptGroupMessage({ group: '120363000000000000@g.us', authorJid: A_JID, msg: Buffer.from('xxxxxxxxxxxxxxxxxxxxxxxxxxxx') }));
