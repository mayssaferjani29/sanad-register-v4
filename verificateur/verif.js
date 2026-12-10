// Sanad witness log: checks done in the browser (or in Node for the tests).
// Uses only WebCrypto: SHA-256 and ECDSA P-256.
// Plain script (no import/export) so the page also works when opened by double-click.
(function () {

const DEBUT = '=== SANAD LOG BEGIN ===';
const FIN = '=== SANAD LOG END ===';
const ZEROS = '0'.repeat(64);
const RE_LIGNE = /^(.*)\|([0-9a-f]{64})\|([0-9a-f]{128})$/;

const enc = new TextEncoder();
const versOctets = (hex) => new Uint8Array(hex.match(/../g).map((h) => parseInt(h, 16)));
const versHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

async function sha256Hex(texte) {
  return versHex(await crypto.subtle.digest('SHA-256', enc.encode(texte)));
}

// Fingerprint shown by the witness: first 8 bytes of SHA-256 of the public key.
async function empreinte(cleHex) {
  const h = await crypto.subtle.digest('SHA-256', versOctets(cleHex));
  return versHex(h).slice(0, 16);
}

function cleValide(cleHex) {
  return typeof cleHex === 'string' && /^04[0-9a-f]{128}$/.test(cleHex.trim().toLowerCase());
}

// Reads what the witness printed (or a saved file). Accepts a full serial capture.
function lireTexte(texte) {
  let brut = texte.replace(/\r/g, '').split('\n');
  const a = brut.lastIndexOf(DEBUT);
  const b = a >= 0 ? brut.indexOf(FIN, a) : -1;
  const encadre = a >= 0;
  if (encadre) brut = brut.slice(a + 1, b >= 0 ? b : undefined);
  let cle = null;
  const lignes = [];
  for (let l of brut) {
    l = l.trim();
    if (l.startsWith('+ ')) l = l.slice(2);
    if (l.startsWith('KEY=')) {
      cle = l.slice(4).toLowerCase();
      continue;
    }
    if (l === '' || l.startsWith('FINGERPRINT=')) continue;
    if (encadre || l.startsWith('SANAD1|')) lignes.push(l);
  }
  return { cle, lignes, complet: encadre && b >= 0 };
}

function champsMessage(msg) {
  const c = {};
  for (const p of msg.split(';')) {
    const i = p.indexOf('=');
    if (i > 0) c[p.slice(0, i)] = p.slice(i + 1);
    else if (p) c[p] = true;
  }
  return c;
}

function decouper(ligne) {
  const m = RE_LIGNE.exec(ligne);
  if (!m) return null;
  const f = m[1].split('|');
  if (f.length !== 11 || f[0] !== 'SANAD1') return null;
  return {
    canonique: m[1],
    hash: m[2],
    sig: m[3],
    seq: Number(f[1]),
    utc: f[2],
    sourceHeure: f[3],
    demarrage: Number(f[4]),
    ms: Number(f[5]),
    rssi: Number(f[6]),
    snr: Number(f[7]),
    origine: f[8],
    message: f[9],
    precedent: f[10],
  };
}


// Checks every line. Returns { resultats, resume }.
async function verifier(lignes, cleHex) {
  const cle = await crypto.subtle.importKey(
    'raw', versOctets(cleHex.trim().toLowerCase()), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const resultats = [];
  let precedentHash = null;  // hash of the last readable record
  let precedentSeq = null;
  for (let i = 0; i < lignes.length; i++) {
    const r = { num: i + 1, texte: lignes[i], erreurs: [], avertissements: [] };
    const d = decouper(lignes[i]);
    if (!d) {
      r.erreurs.push('illisible');
      resultats.push(r);
      continue;
    }
    Object.assign(r, d);
    if ((await sha256Hex(d.canonique)) !== d.hash) r.erreurs.push('hash');
    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' }, cle, versOctets(d.sig), enc.encode(d.canonique));
    if (!ok) r.erreurs.push('signature');
    const attendu = precedentHash === null ? (d.seq === 1 ? ZEROS : null) : precedentHash;
    if (attendu !== null && d.precedent !== attendu) r.erreurs.push('chaine');
    if (precedentHash === null && d.seq !== 1) r.avertissements.push({ code: 'debut', seq: d.seq });
    if (precedentSeq !== null && d.seq !== precedentSeq + 1) {
      if (d.seq > precedentSeq + 1) r.avertissements.push({ code: 'manquants', de: precedentSeq + 1, a: d.seq - 1 });
      else r.avertissements.push({ code: 'ordre', seq: d.seq, prec: precedentSeq });
    }
    if (d.origine === 'WITNESS' && d.message.startsWith('GAP;'))
      r.avertissements.push({ code: 'trou_temoin', detail: d.message.slice(4) });
    if (d.origine === 'WITNESS' && d.message.includes('NEW_KEY') && d.seq !== 1) r.avertissements.push({ code: 'nouvelle_cle' });
    if (d.origine === 'SIM') r.avertissements.push({ code: 'simule' });
    if (d.sourceHeure === 'NONE') r.avertissements.push({ code: 'sans_heure' });
    r.ok = r.erreurs.length === 0;
    precedentHash = d.hash;
    precedentSeq = d.seq;
    resultats.push(r);
  }
  const erreurs = resultats.filter((r) => r.erreurs.length);
  const resume = {
    total: resultats.length,
    valides: resultats.length - erreurs.length,
    erreurs: erreurs.length,
    avertissements: resultats.filter((r) => r.avertissements.length).length,
    premiereErreur: erreurs.length ? erreurs[0].num : null,
  };
  return { resultats, resume };
}

// Groups alert messages by worker belt and alert number.
function evenements(resultats) {
  const cas = new Map();
  const dernierParId = new Map();
  for (const r of resultats) {
    if (!r.message || (r.origine !== 'LORA' && r.origine !== 'SIM')) continue;
    const c = champsMessage(r.message);
    const id = c.ID;
    if (!id) continue;
    let n = c.N;
    if (n === undefined && c.CMD === 'BIP') n = dernierParId.get(id);
    if (n === undefined) continue;
    const cle = `${id}-${n}`;
    if (!cas.has(cle)) {
      cas.set(cle, { id, n, type: null, debut: null, recus: 0, position: null, vu: null, ferme: null,
        fin: null, bips: [], enregistrements: [], integre: true, simule: false });
    }
    const e = cas.get(cle);
    e.enregistrements.push(r.seq);
    if (!r.ok) e.integre = false;
    if (r.origine === 'SIM') e.simule = true;
    const moment = { utc: r.utc, seq: r.seq };
    if (c.TYPE === 'CHUTE' || c.TYPE === 'SOS') {
      e.type = e.type || c.TYPE;
      e.recus++;
      if (!e.debut) e.debut = moment;
      if (c.FIX === '1' && c.LAT && !e.position) e.position = { lat: Number(c.LAT), lon: Number(c.LON) };
      dernierParId.set(id, n);
    } else if (c.TYPE === 'FIN') e.fin = e.fin || moment;
    else if (c.CMD === 'VU') e.vu = e.vu || moment;
    else if (c.CMD === 'FERME') e.ferme = e.ferme || moment;
    else if (c.CMD === 'BIP') e.bips.push(moment);
  }
  return [...cas.values()].filter((e) => e.type);
}

function ecart(a, b) {
  if (!a || !b || a.utc === '-' || b.utc === '-') return null;
  const s = Math.round((Date.parse(b.utc) - Date.parse(a.utc)) / 1000);
  if (Number.isNaN(s)) return null;
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, '0')} s`;
}

const API = { DEBUT, FIN, sha256Hex, empreinte, cleValide, lireTexte, champsMessage, verifier, evenements, ecart };
if (typeof module !== 'undefined' && module.exports) module.exports = API;
else globalThis.SanadVerif = API;
})();
