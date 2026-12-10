// Checks a log file with the firmware's own C code (rc_verifier).
// Used to prove that logs made by the browser simulator have exactly the firmware's format.
#include <stdio.h>
#include <string.h>
#include "registre_core.h"
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  FILE *f = fopen(argv[1], "r");
  if (!f) return 2;
  static char l[1024];
  uint8_t q[65];
  bool cle = false;
  char prev[65];
  memset(prev, '0', 64);
  prev[64] = 0;
  int n = 0, bad = 0;
  while (fgets(l, sizeof l, f)) {
    l[strcspn(l, "\r\n")] = 0;
    if (!strncmp(l, "KEY=", 4)) { cle = rc_unhex(l + 4, q, 65) == 0; continue; }
    if (strncmp(l, "SANAD1|", 7)) continue;
    uint32_t s; char h[65] = "";
    int e = rc_verifier(l, q, prev, &s, h);
    n++;
    if (e) { bad++; printf("line %d: %s\n", n, rc_texte_erreur(e)); }
    if (h[0]) strcpy(prev, h);
  }
  printf("C verifier: %d records, %d problem(s)%s\n", n, bad, cle ? "" : " (no key)");
  return bad || !cle;
}
