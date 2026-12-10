#pragma once
#include "Arduino.h"
struct Paquet { std::string texte; int rssi; float snr; };
class FakeLoRa {
 public:
  std::deque<Paquet> file;  // packets "in the air"
  std::string courant; size_t pos = 0; int rssi = 0; float snr = 0;
  void setPins(int, int, int) {}
  int begin(long) { return 1; }
  void setSpreadingFactor(int) {}
  void setSyncWord(int) {}
  void enableCrc() {}
  void receive() {}
  int parsePacket() { if (file.empty()) return 0; Paquet p = file.front(); file.pop_front(); courant = p.texte; pos = 0; rssi = p.rssi; snr = p.snr; return (int)courant.size(); }
  int available() { return pos < courant.size(); }
  int read() { return pos < courant.size() ? (unsigned char)courant[pos++] : -1; }
  int packetRssi() { return rssi; }
  float packetSnr() { return snr; }
  void envoyer(const char *t, int r = -60, float s = 9.5f) { file.push_back({t, r, s}); }
};
extern FakeLoRa LoRa;
