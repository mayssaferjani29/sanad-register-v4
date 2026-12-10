// Sanad witness logger.
// A separate ESP32 + LoRa RA-02 that listens to the Sanad belts and relay, never transmits,
// and keeps a signed, hash-chained log of accident messages in its own flash.
// Nothing in the Sanad belt, relay or app has to change.
//
// Serial commands (115200 baud, end with Enter):
//   k          show the public key and its fingerprint
//   l          print the whole log (read by the web verifier)
//   v          check the whole log on the device
//   t <epoch>  set the UTC time (seconds since 1970) when there is no GPS
//   s <msg>    add a simulated message, e.g.  s ID=3;TYPE=CHUTE;N=7;FIX=0
//   ?          help

#include <Arduino.h>
#include <LittleFS.h>
#include <LoRa.h>
#include <Preferences.h>
#include <SPI.h>
#include <time.h>
#if __has_include(<esp_random.h>)
#include <esp_random.h>
#else
#include <esp_system.h>
#endif

#include "config.h"
#include "registre_core.h"

#if AVEC_GPS
#include <TinyGPSPlus.h>
static TinyGPSPlus gps;
#endif

static const char ZEROS64[] = "0000000000000000000000000000000000000000000000000000000000000000";

static Preferences nvs;
static RcCle cle;
static char empreinte[17];
static uint32_t seq = 0;  // number of the last record written
static char dernierHash[65];
static uint32_t boot = 0;
static bool loraOk = false;
static bool heureGpsAnnoncee = false;
static time_t heurePc = 0;
static uint32_t heurePcMs = 0;
static char entree[200];
static int nEntree = 0;
static uint32_t finLed = 0;

static int aleatoire(void *, unsigned char *out, size_t len) {
  esp_fill_random(out, len);  // hardware random number generator
  return 0;
}

// ---------------- Time ----------------
static void heureUtc(char out[21], const char **src) {
#if AVEC_GPS
  if (gps.date.isValid() && gps.time.isValid() && gps.date.year() >= 2024 && gps.time.age() < 3000) {
    snprintf(out, 21, "%04d-%02d-%02dT%02d:%02d:%02dZ", gps.date.year(), gps.date.month(),
             gps.date.day(), gps.time.hour(), gps.time.minute(), gps.time.second());
    *src = "GPS";
    return;
  }
#endif
  if (heurePc != 0) {
    time_t t = heurePc + (time_t)((millis() - heurePcMs) / 1000);
    struct tm tmv;
    gmtime_r(&t, &tmv);
    strftime(out, 21, "%Y-%m-%dT%H:%M:%SZ", &tmv);
    *src = "PC";
    return;
  }
  strcpy(out, "-");
  *src = "NONE";
}

// ---------------- Writing a record ----------------
static bool ajouter(const char *origine, const char *message, int rssi, float snr) {
  char utc[21];
  const char *src;
  heureUtc(utc, &src);
  char ligne[RC_LIGNE_MAX];
  char hash[65];
  uint32_t n = seq + 1;
  int e = rc_ligne(ligne, sizeof(ligne), n, utc, src, boot, millis(), rssi, snr, origine, message,
                   dernierHash, &cle, aleatoire, NULL, hash);
  if (e != RC_OK) {
    Serial.printf("! record not written: %s\n", rc_texte_erreur(e));
    return false;
  }
  File f = LittleFS.open(FICHIER_REGISTRE, "a");
  if (!f) {
    Serial.println("! cannot open the log file");
    return false;
  }
  size_t ecrit = f.print(ligne);
  ecrit += f.print('\n');
  f.close();
  if (ecrit != strlen(ligne) + 1) {
    Serial.println("! write error (is the flash full?)");
    return false;
  }
  seq = n;
  strcpy(dernierHash, hash);
  nvs.putUInt("seq", seq);
  nvs.putString("hash", dernierHash);
  Serial.print("+ ");
  Serial.println(ligne);
  digitalWrite(LED_TEMOIN, HIGH);
  finLed = millis() + 150;
  return true;
}

// ---------------- Start-up: key and end of the log ----------------
static bool chargerCle(bool *nouvelle) {
  *nouvelle = false;
  if (nvs.getBytesLength("d") == 32 && nvs.getBytesLength("q") == 65) {
    nvs.getBytes("d", cle.d, 32);
    nvs.getBytes("q", cle.q, 65);
    if (rc_cle_verifier(&cle, aleatoire, NULL) == RC_OK) return true;
    Serial.println("! stored key is damaged: a new key is created");
  }
  if (rc_cle_generer(&cle, aleatoire, NULL) != RC_OK) return false;
  nvs.putBytes("d", cle.d, 32);
  nvs.putBytes("q", cle.q, 65);
  *nouvelle = true;
  return true;
}

// Reads the last complete line of the file. Returns:
//  0 empty file, 1 last line read, 2 last line unreadable.
// *incomplete is true when the file does not end with a newline (power cut while writing).
static int lireFin(uint32_t *seqFichier, char hash[65], bool *incomplete) {
  *incomplete = false;
  File f = LittleFS.open(FICHIER_REGISTRE, "r");
  if (!f) return 0;
  size_t taille = f.size();
  if (taille == 0) {
    f.close();
    return 0;
  }
  const size_t FENETRE = 2 * RC_LIGNE_MAX;
  size_t debut = taille > FENETRE ? taille - FENETRE : 0;
  static char buf[2 * RC_LIGNE_MAX + 1];
  f.seek(debut);
  size_t n = f.read((uint8_t *)buf, taille - debut);
  f.close();
  buf[n] = '\0';
  if (n == 0) return 2;
  if (buf[n - 1] == '\n') {
    buf[--n] = '\0';
  } else {
    *incomplete = true;  // drop the partial line
    char *p = strrchr(buf, '\n');
    if (p == NULL) return 2;
    *p = '\0';
  }
  char *der = strrchr(buf, '\n');
  der = der ? der + 1 : buf;
  return rc_lire_fin(der, seqFichier, hash) == RC_OK ? 1 : 2;
}

static void reprendre(char *ecart, size_t taille) {
  ecart[0] = '\0';
  strcpy(dernierHash, ZEROS64);
  uint32_t seqFichier = 0;
  bool incomplete = false;
  int etat = lireFin(&seqFichier, dernierHash, &incomplete);
  if (etat != 1) strcpy(dernierHash, ZEROS64);
  if (incomplete) {
    File f = LittleFS.open(FICHIER_REGISTRE, "a");  // end the partial line
    if (f) {
      f.print('\n');
      f.close();
    }
  }
  uint32_t seqNvs = nvs.getUInt("seq", 0);
  seq = seqFichier > seqNvs ? seqFichier : seqNvs;

  size_t k = 0;
  if (etat == 2) k += snprintf(ecart + k, taille - k, "UNREADABLE_END;");
  if (incomplete) k += snprintf(ecart + k, taille - k, "INCOMPLETE_LINE;");
  if (seqNvs > seqFichier)
    k += snprintf(ecart + k, taille - k, "MISSING_RECORDS;LAST_WRITTEN=%lu;LAST_IN_FILE=%lu;",
                  (unsigned long)seqNvs, (unsigned long)seqFichier);
  if (k > 0) ecart[k - 1] = '\0';  // remove the last ';'
}

// ---------------- Serial commands ----------------
static void afficherCle() {
  char qhex[131];
  rc_hex(cle.q, 65, qhex);
  Serial.printf("KEY=%s\n", qhex);
  Serial.printf("FINGERPRINT=%s\n", empreinte);
}

// Calls traiter(line) for each line of the log file.
template <typename F>
static void parcourir(F traiter) {
  File f = LittleFS.open(FICHIER_REGISTRE, "r");
  if (!f) return;
  static char ligne[RC_LIGNE_MAX + 64];
  size_t n = 0;
  while (f.available()) {
    int c = f.read();
    if (c < 0) break;
    if (c == '\n') {
      ligne[n] = '\0';
      if (n > 0) traiter(ligne);
      n = 0;
    } else if (n < sizeof(ligne) - 1) {
      ligne[n++] = (char)c;
    }
  }
  if (n > 0) {
    ligne[n] = '\0';
    traiter(ligne);
  }
  f.close();
}

static void imprimerRegistre() {
  Serial.println("=== SANAD LOG BEGIN ===");
  afficherCle();
  parcourir([](const char *l) { Serial.println(l); });
  Serial.println("=== SANAD LOG END ===");
}

static void verifierRegistre() {
  char prev[65];
  strcpy(prev, ZEROS64);
  uint32_t nb = 0, erreurs = 0;
  parcourir([&](const char *l) {
    nb++;
    uint32_t s = 0;
    char h[65] = "";
    int e = rc_verifier(l, cle.q, prev, &s, h);
    if (e != RC_OK) {
      erreurs++;
      Serial.printf("VERIFY line %lu (record %lu): %s\n", (unsigned long)nb, (unsigned long)s,
                    rc_texte_erreur(e));
    }
    if (h[0]) strcpy(prev, h);
  });
  if (erreurs == 0) Serial.printf("VERIFY OK: %lu records, chain and signatures valid\n", (unsigned long)nb);
  else Serial.printf("VERIFY FAILED: %lu problem(s) in %lu lines\n", (unsigned long)erreurs, (unsigned long)nb);
}

static void aide() {
  Serial.println("Commands: k = key, l = print log, v = verify, t <epoch> = set UTC time,");
  Serial.println("          s <message> = simulated message, ? = help");
}

static void commande(char *c) {
  while (*c == ' ') c++;
  if (c[0] == '\0') return;
  switch (c[0]) {
    case 'k': afficherCle(); break;
    case 'l': imprimerRegistre(); break;
    case 'v': verifierRegistre(); break;
    case 't': {
      long long e = atoll(c + 1);
      if (e < 1700000000LL) {
        Serial.println("! usage: t <seconds since 1970>, e.g. t 1765389600");
        break;
      }
      heurePc = (time_t)e;
      heurePcMs = millis();
      ajouter("WITNESS", "TIME;SRC=PC", 0, 0);
      break;
    }
    case 's': {
      const char *m = c + 1;
      while (*m == ' ') m++;
      if (*m == '\0') {
        Serial.println("! usage: s ID=3;TYPE=CHUTE;N=7;FIX=0");
        break;
      }
      ajouter("SIM", m, 0, 0);
      break;
    }
    case '?':
    case 'h': aide(); break;
    default: Serial.println("? unknown command"); aide();
  }
}

static void lireSerie() {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      entree[nEntree] = '\0';
      if (nEntree > 0) commande(entree);
      nEntree = 0;
    } else if (nEntree < (int)sizeof(entree) - 1) {
      entree[nEntree++] = c;
    }
  }
}

// ---------------- LoRa ----------------
static bool aGarder(const char *m) {
  if (JOURNALISER_TOUT) return true;
  return strstr(m, "TYPE=CHUTE") || strstr(m, "TYPE=SOS") || strstr(m, "TYPE=FIN") ||
         strstr(m, "CMD=VU") || strstr(m, "CMD=FERME") || strstr(m, "CMD=BIP");
}

static void lireLoRa() {
  if (!loraOk) return;
  int taille = LoRa.parsePacket();
  if (taille <= 0) return;
  char buf[256];
  int n = 0;
  while (LoRa.available()) {
    int c = LoRa.read();
    if (n < (int)sizeof(buf) - 1) buf[n++] = (char)c;
  }
  buf[n] = '\0';
  int rssi = LoRa.packetRssi();
  float snr = LoRa.packetSnr();
  if (aGarder(buf)) ajouter("LORA", buf, rssi, snr);
  else Serial.printf("  (not kept) %s\n", buf);
}

// ---------------- Arduino ----------------
void setup() {
  Serial.begin(115200);
  delay(300);
  pinMode(LED_TEMOIN, OUTPUT);
  digitalWrite(LED_TEMOIN, LOW);
  Serial.println();
  Serial.println("Sanad witness logger");
  heurePc = 0;
  heureGpsAnnoncee = false;
  nEntree = 0;
  finLed = 0;

  if (!LittleFS.begin(true)) {
    Serial.println("! LittleFS could not start. Check the partition table.");
  }
  nvs.begin("registre", false);
  boot = nvs.getUInt("boot", 0) + 1;
  nvs.putUInt("boot", boot);

  bool nouvelleCle = false;
  if (!chargerCle(&nouvelleCle)) {
    Serial.println("! could not create a key. Stopped.");
    while (true) delay(1000);
  }
  rc_empreinte(cle.q, empreinte);

  char ecart[RC_MSG_MAX - 8];
  reprendre(ecart, sizeof(ecart));

#if AVEC_GPS
  Serial2.begin(GPS_BAUD, SERIAL_8N1, GPS_RX, GPS_TX);
#endif

  SPI.begin(LORA_SCK, LORA_MISO, LORA_MOSI, LORA_NSS);
  LoRa.setPins(LORA_NSS, LORA_RST, LORA_DIO0);
  if (LoRa.begin(LORA_FREQ)) {
    LoRa.setSpreadingFactor(LORA_SF);
    LoRa.setSyncWord(LORA_SYNC);
    LoRa.enableCrc();
    loraOk = true;
  } else {
    Serial.println("! LoRa module not found. Check the wiring, the antenna and the 3.3 V.");
  }

  char msg[RC_MSG_MAX + 1];
  snprintf(msg, sizeof(msg), "BOOT;N=%lu;KEY=%s;LORA=%s%s", (unsigned long)boot, empreinte,
           loraOk ? "OK" : "ABSENT", nouvelleCle ? ";NEW_KEY" : "");
  ajouter("WITNESS", msg, 0, 0);
  if (ecart[0] != '\0') {
    snprintf(msg, sizeof(msg), "GAP;%s", ecart);
    ajouter("WITNESS", msg, 0, 0);
  }
  Serial.printf("Ready. %lu records. Key fingerprint %s\n", (unsigned long)seq, empreinte);
  aide();
}

void loop() {
#if AVEC_GPS
  while (Serial2.available()) gps.encode(Serial2.read());
  if (!heureGpsAnnoncee && gps.date.isValid() && gps.time.isValid() && gps.date.year() >= 2024) {
    heureGpsAnnoncee = true;
    ajouter("WITNESS", "TIME;SRC=GPS", 0, 0);
  }
#endif
  lireLoRa();
  lireSerie();
  if (finLed != 0 && (int32_t)(millis() - finLed) >= 0) {
    digitalWrite(LED_TEMOIN, LOW);
    finLed = 0;
  }
}
