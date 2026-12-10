// Runs the real witness firmware (temoin/src/main.cpp) on a PC with fake LoRa, flash and NVS.
// Writes three logs into the folder given as argument:
//   normal.log      a shift with one fall and one SOS
//   tronque.log     same, after the last records were deleted by hand
//   coupure.log     same, after a power cut in the middle of a write
#include <Arduino.h>
#include <LittleFS.h>
#include <LoRa.h>
#include <Preferences.h>
#include <SPI.h>

#include <fstream>
#include <sstream>
#include <vector>

uint32_t g_millis = 0;
FakeSerial Serial, Serial2;
FakeLittleFS LittleFS;
FakeSPI SPI;
FakeLoRa LoRa;
std::string g_racine;
std::map<std::string, std::vector<uint8_t>> g_nvs;

void setup();
void loop();

static void tourner(uint32_t ms) {
  for (uint32_t i = 0; i < ms; i += 10) {
    g_millis += 10;
    loop();
  }
}
static void taper(const char *c) {
  Serial.taper(c);
  tourner(50);
}
static void recevoir(const char *m, uint32_t apres_ms) {
  LoRa.envoyer(m);
  tourner(apres_ms);
}
static std::string extraire_registre() {
  size_t debut = Serial.sortie.size();
  taper("l");
  std::string s = Serial.sortie.substr(debut);
  size_t a = s.find("=== SANAD LOG BEGIN ===");
  size_t b = s.find("=== SANAD LOG END ===");
  return s.substr(a, b - a + strlen("=== SANAD LOG END ===")) + "\n";
}
static void ecrire(const std::string &chemin, const std::string &texte) {
  std::ofstream(chemin) << texte;
}
static std::vector<std::string> lignes(const std::string &chemin) {
  std::ifstream f(chemin);
  std::vector<std::string> v;
  std::string l;
  while (std::getline(f, l)) v.push_back(l);
  return v;
}
static void redemarrer() {
  printf("\n--- reboot ---\n");
  g_millis = 0;
  setup();
}
static bool contient(const char *t) { return Serial.sortie.find(t) != std::string::npos; }

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  std::string dossier = argv[1];
  g_racine = dossier + "/flash";
  std::string fichier = g_racine + "/registre.log";
  remove(fichier.c_str());
  int echecs = 0;
  auto attendre = [&](bool ok, const char *quoi) {
    printf("%s %s\n", ok ? "[PASS]" : "[FAIL]", quoi);
    if (!ok) echecs++;
  };

  // ---- A normal shift ----
  setup();
  taper("t 1796922000");  // 2026-12-10 17:00:00 UTC
  recevoir("ID=1;TYPE=VIE;ETAT=OK;FIX=0\n", 15000);  // heartbeat: not kept
  recevoir("ID=3;TYPE=CHUTE;N=12;LAT=36.843738;LON=10.168125;FIX=1\n", 10000);
  recevoir("ID=3;TYPE=CHUTE;N=12;LAT=36.843738;LON=10.168125;FIX=1\n", 3000);
  recevoir("ID=3;CMD=VU;N=12", 2000);
  recevoir("ID=3;CMD=BIP", 95000);
  recevoir("ID=3;CMD=FERME;N=12", 600000);
  recevoir("ID=2;TYPE=SOS;N=4;FIX=0\n", 4000);
  recevoir("ID=2;TYPE=FIN;N=4\n", 1000);
  recevoir("ID=1;TYPE=BILAN;M30=12;M60=3;FLEX=40\n", 1000);  // posture: not kept
  taper("s ID=5;TYPE=CHUTE;N=1;FIX=0");
  taper("v");
  attendre(contient("VERIFY OK: 10 records"), "device check after one shift (10 records)");
  redemarrer();
  taper("v");
  attendre(contient("VERIFY OK: 11 records"), "chain continues after a reboot");
  std::string normal = extraire_registre();
  ecrire(dossier + "/normal.log", normal);
  attendre(normal.find("TYPE=VIE") == std::string::npos && normal.find("TYPE=BILAN") == std::string::npos,
           "heartbeats and posture summaries are not kept");

  // ---- Someone deletes the last two records ----
  std::vector<std::string> v = lignes(fichier);
  {
    std::ofstream f(fichier);
    for (size_t i = 0; i + 2 < v.size(); i++) f << v[i] << "\n";
  }
  redemarrer();
  attendre(contient("GAP;MISSING_RECORDS;LAST_WRITTEN=11;LAST_IN_FILE=9"), "deleted records are reported at start-up");
  ecrire(dossier + "/tronque.log", extraire_registre());

  // ---- Power cut in the middle of a write ----
  {
    std::ofstream f(fichier, std::ios::app);
    f << "SANAD1|14|2025-12-10T18:30:00Z|PC|4|12|-60|9.5|LORA|ID=3;TYPE=CH";  // no newline
  }
  redemarrer();
  attendre(contient("GAP;INCOMPLETE_LINE"), "half-written line is reported at start-up");
  size_t avant = Serial.sortie.size();
  taper("v");
  std::string rep = Serial.sortie.substr(avant);
  attendre(rep.find("unreadable line") != std::string::npos, "device check flags the half-written line");
  ecrire(dossier + "/coupure.log", extraire_registre());

  printf("\n%s (%d failure(s))\n", echecs ? "SOME TESTS FAILED" : "ALL DEVICE TESTS PASSED", echecs);
  return echecs ? 1 : 0;
}
