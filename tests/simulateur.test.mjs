// The browser simulator must write logs the firmware itself accepts.
// Usage: node tests/simulateur.test.mjs <output folder>
import { createRequire } from 'node:module';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
const require = createRequire(import.meta.url);
const { TemoinSimule } = require('../verificateur/simulateur.js');
const { lireTexte, verifier } = require('../verificateur/verif.js');

const dossier = process.argv[2] || 'tests/sortie';
const t = await new TemoinSimule().demarrer();
const n = t.nouvelleAlerte(3);
t.avancer(15); await t.radio(`ID=3;TYPE=CHUTE;N=${n};LAT=36.843738;LON=10.168125;FIX=1`);
t.avancer(10); await t.radio(`ID=3;TYPE=CHUTE;N=${n};LAT=36.843738;LON=10.168125;FIX=1`);
t.avancer(3); await t.radio(`ID=3;CMD=VU;N=${n}`);
t.avancer(1); await t.radio('ID=1;TYPE=VIE;ETAT=OK;FIX=0');
t.avancer(90); await t.radio(`ID=3;CMD=FERME;N=${n}`);
await t.ajouter('SIM', 'odd | message\n', 0, 0);
writeFileSync(join(dossier, 'simule.log'), t.texte());
const lu = lireTexte(t.texte());
const res = await verifier(lu.lignes, lu.cle);
let ok = res.resume.erreurs === 0 && lu.lignes.length === 7;
console.log(`${ok ? '[PASS]' : '[FAIL]'} simulated log valid in the verifier (${lu.lignes.length} records)`);
await t.effacerFinPuisRedemarrer(2);
const res2 = await verifier(lireTexte(t.texte()).lignes, t.cle);
const gap = res2.resume.erreurs === 0 && res2.resultats.some((r) => r.message && r.message.startsWith('GAP;MISSING_RECORDS'));
console.log(`${gap ? '[PASS]' : '[FAIL]'} simulated deletion is reported like on the device`);
writeFileSync(join(dossier, 'simule2.log'), t.texte());
process.exit(ok && gap ? 0 : 1);
