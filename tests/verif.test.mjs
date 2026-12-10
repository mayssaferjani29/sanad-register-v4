// Checks the web verifier against logs written by the real firmware (see tests/hote).
// Usage: node tests/verif.test.mjs <folder with normal.log, tronque.log, coupure.log>
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
const { lireTexte, verifier, evenements, sha256Hex, empreinte } = createRequire(import.meta.url)('../verificateur/verif.js');

const dossier = process.argv[2] || 'tests/sortie';
let echecs = 0;
const test = (ok, quoi) => {
  console.log(`${ok ? '[PASS]' : '[FAIL]'} ${quoi}`);
  if (!ok) echecs++;
};
const lire = (nom) => lireTexte(readFileSync(join(dossier, nom), 'utf8'));
const lignesAvecErreur = (res) => res.resultats.filter((r) => r.erreurs.length).map((r) => [r.num, r.erreurs.join('+')]);

// 1. Untouched log
const normal = lire('normal.log');
test(normal.complet && normal.cle && normal.lignes.length === 11, 'log and key read from the witness output');
let res = await verifier(normal.lignes, normal.cle);
test(res.resume.erreurs === 0 && res.resume.valides === 11, 'untouched log: all 11 records valid');
const ev = evenements(res.resultats);
const chute = ev.find((e) => e.id === '3' && e.n === '12');
test(chute && chute.type === 'CHUTE' && chute.recus === 2 && chute.position && chute.vu && chute.ferme && chute.bips.length === 1,
  'fall of belt 3: 2 alerts, position, "on my way", ring, closed');
const sos = ev.find((e) => e.id === '2' && e.n === '4');
test(sos && sos.type === 'SOS' && sos.fin, 'SOS of belt 2 cancelled by the worker');
test(ev.find((e) => e.id === '5').simule, 'simulated message is marked as simulated');
const fpWitness = readFileSync(join(dossier, 'normal.log'), 'utf8').match(/FINGERPRINT=([0-9a-f]{16})/)[1];
test((await empreinte(normal.cle)) === fpWitness, 'fingerprint computed in the browser = fingerprint shown by the witness');

// 2. One word changed in a record (hash left as it was)
let l = [...normal.lignes];
l[2] = l[2].replace('N=12', 'N=13');
res = await verifier(l, normal.cle);
test(JSON.stringify(lignesAvecErreur(res)) === JSON.stringify([[3, 'hash+signature']]), 'changed text is caught on that line only');

// 3. Changed record with its hash recomputed: signature fails and the next link breaks
l = [...normal.lignes];
const parts = l[3].split('|');
parts[9] = parts[9].replace('LAT=36.843738', 'LAT=36.900000');
const canon = parts.slice(0, 11).join('|');
parts[11] = await sha256Hex(canon);
l[3] = parts.join('|');
res = await verifier(l, normal.cle);
test(JSON.stringify(lignesAvecErreur(res)) === JSON.stringify([[4, 'signature'], [5, 'chaine']]),
  'forged record with a new hash: signature fails, chain breaks after it');

// 4. One record removed from the middle
l = [...normal.lignes];
l.splice(4, 1);
res = await verifier(l, normal.cle);
test(lignesAvecErreur(res).length === 1 && res.resultats[4].erreurs.includes('chaine') &&
  res.resultats[4].avertissements.some((a) => a.code === 'manquants' && a.de === 5 && a.a === 5), 'removed record: chain broken and gap reported');

// 5. Two records swapped
l = [...normal.lignes];
[l[5], l[6]] = [l[6], l[5]];
res = await verifier(l, normal.cle);
test(res.resume.erreurs >= 2, 'swapped records are caught');

// 6. Wrong key
let ok = false;
try {
  res = await verifier(normal.lignes, normal.cle.slice(0, -2) + (normal.cle.endsWith('00') ? '01' : '00'));
  ok = res.resume.valides === 0;
} catch (e) {
  ok = true; // key that is not on the curve is refused
}
test(ok, 'another key: nothing is accepted');

// 7. Last records deleted on the device
const tronque = lire('tronque.log');
res = await verifier(tronque.lignes, tronque.cle);
const avert = res.resultats.flatMap((r) => r.avertissements);
test(res.resume.erreurs === 0 && avert.some((a) => a.code === 'manquants' && a.de === 10 && a.a === 11) &&
  avert.some((a) => a.code === 'trou_temoin' && a.detail.includes('MISSING_RECORDS')),
  'deleted end of log: chain intact but the gap is reported (numbers and witness GAP record)');

// 8. Power cut while writing
const coupure = lire('coupure.log');
res = await verifier(coupure.lignes, coupure.cle);
test(JSON.stringify(lignesAvecErreur(res).map((x) => x[1])) === JSON.stringify(['illisible']) &&
  res.resultats.some((r) => r.message === 'GAP;INCOMPLETE_LINE'), 'half-written line: flagged, rest of the chain valid');

console.log(`\n${echecs ? 'SOME TESTS FAILED' : 'ALL VERIFIER TESTS PASSED'} (${echecs} failure(s))`);
process.exit(echecs ? 1 : 0);
