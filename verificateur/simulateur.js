// Sanad witness simulated in the browser, for demonstrations without the ESP32 board.
// Writes records in exactly the same format as the witness firmware (temoin/src/registre_core.cpp):
//   SANAD1|seq|utc|time_src|boot|ms|rssi|snr|origin|message|prev_hash|hash|signature
// The key pair is created in the browser (WebCrypto, ECDSA P-256) and never leaves the page.
(function () {
const ZEROS = '0'.repeat(64);
const enc = new TextEncoder();
const versHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

// Same cleaning as rc_nettoyer() in the firmware.
function nettoyer(m) {
  let s = String(m).replace(/^\s+/, '');
  let out = '';
  for (const ch of s) {
    if (out.length >= 120) break;
    const c = ch.charCodeAt(0);
    out += ch === '|' || c < 32 || c > 126 ? '_' : ch;
  }
  out = out.replace(/[_ ]+$/, '');
  return out === '' ? '-' : out;
}

const iso = (ms) => new Date(ms).toISOString().slice(0, 19) + 'Z';

class TemoinSimule {
  async demarrer() {
    this.paire = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    this.cle = versHex(await crypto.subtle.exportKey('raw', this.paire.publicKey));
    const octets = new Uint8Array(this.cle.match(/../g).map((h) => parseInt(h, 16)));
    this.empreinte = versHex(await crypto.subtle.digest('SHA-256', octets)).slice(0, 16);
    this.lignes = [];       // the "flash"
    this.nvsSeq = 0;        // the "NVS": last number and hash written
    this.nvsHash = ZEROS;
    this.demarrages = 0;
    this.horloge = Date.now();
    this.numeros = {};      // alert number per belt
    await this.redemarrer(true);
    return this;
  }

  avancer(secondes) {
    this.horloge = Math.max(this.horloge + secondes * 1000, Date.now());
  }

  // Same start-up checks as reprendre() in the firmware.
  async redemarrer(premier = false) {
    this.demarrages++;
    this.debutBoot = this.horloge;
    let seqFichier = 0, hashFichier = ZEROS;
    const derniere = this.lignes[this.lignes.length - 1];
    if (derniere) {
      const m = /^SANAD1\|(\d+)\|.*\|([0-9a-f]{64})\|[0-9a-f]{128}$/.exec(derniere);
      if (m) { seqFichier = Number(m[1]); hashFichier = m[2]; }
    }
    const nvsAvant = this.nvsSeq;
    this.seq = Math.max(seqFichier, nvsAvant);
    this.hash = hashFichier;
    await this.ajouter('WITNESS', `BOOT;N=${this.demarrages};KEY=${this.empreinte};LORA=OK${premier ? ';NEW_KEY' : ''}`, 0, 0, true);
    if (nvsAvant > seqFichier)
      await this.ajouter('WITNESS', `GAP;MISSING_RECORDS;LAST_WRITTEN=${nvsAvant};LAST_IN_FILE=${seqFichier}`, 0, 0);
    await this.ajouter('WITNESS', 'TIME;SRC=PC', 0, 0);
  }

  async ajouter(origine, message, rssi, snr, sansHeure = false) {
    const n = this.seq + 1;
    const utc = sansHeure ? '-' : iso(this.horloge);
    const src = sansHeure ? 'NONE' : 'PC';
    const ms = Math.max(0, Math.round(this.horloge - this.debutBoot)) + 300;
    const canon = `SANAD1|${n}|${utc}|${src}|${this.demarrages}|${ms}|${rssi}|${Number(snr).toFixed(1)}|${origine}|${nettoyer(message)}|${this.hash}`;
    const hash = versHex(await crypto.subtle.digest('SHA-256', enc.encode(canon)));
    const sig = versHex(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.paire.privateKey, enc.encode(canon)));
    const ligne = `${canon}|${hash}|${sig}`;
    this.lignes.push(ligne);
    this.seq = n;
    this.hash = hash;
    this.nvsSeq = n;
    this.nvsHash = hash;
    return ligne;
  }

  // A radio message "heard" by the witness. Keeps only accident messages, like the firmware.
  async radio(message) {
    if (!/TYPE=(CHUTE|SOS|FIN)|CMD=(VU|FERME|BIP)/.test(message)) return null;
    const rssi = -55 - Math.floor(Math.random() * 40);
    const snr = Math.round((5 + Math.random() * 6) * 10) / 10;
    return this.ajouter('LORA', message, rssi, snr);
  }

  nouvelleAlerte(belt) {
    this.numeros[belt] = (this.numeros[belt] || 0) + 1;
    return this.numeros[belt];
  }

  // An attack: the witness is switched off, someone deletes the last records from its flash,
  // then switches it on again. The NVS still remembers the real last number.
  async effacerFinPuisRedemarrer(k) {
    this.lignes.splice(Math.max(0, this.lignes.length - k), k);
    this.avancer(60);
    await this.redemarrer();
  }

  texte() {
    return ['=== SANAD LOG BEGIN ===', `KEY=${this.cle}`, `FINGERPRINT=${this.empreinte}`, ...this.lignes, '=== SANAD LOG END ==='].join('\n') + '\n';
  }
}

const API = { TemoinSimule, nettoyer };
if (typeof module !== 'undefined' && module.exports) module.exports = API;
else globalThis.SanadSimulateur = API;
})();
