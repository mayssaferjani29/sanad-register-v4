#pragma once
#include "Arduino.h"
#include <map>
#include <vector>
extern std::map<std::string, std::vector<uint8_t>> g_nvs;  // survives a simulated reboot
class Preferences {
 public:
  bool begin(const char *, bool) { return true; }
  uint32_t getUInt(const char *k, uint32_t d) { auto it = g_nvs.find(k); if (it == g_nvs.end()) return d; uint32_t v; memcpy(&v, it->second.data(), 4); return v; }
  size_t putUInt(const char *k, uint32_t v) { g_nvs[k] = std::vector<uint8_t>((uint8_t *)&v, (uint8_t *)&v + 4); return 4; }
  size_t getBytesLength(const char *k) { auto it = g_nvs.find(k); return it == g_nvs.end() ? 0 : it->second.size(); }
  size_t getBytes(const char *k, void *b, size_t n) { auto it = g_nvs.find(k); if (it == g_nvs.end()) return 0; size_t m = it->second.size() < n ? it->second.size() : n; memcpy(b, it->second.data(), m); return m; }
  size_t putBytes(const char *k, const void *b, size_t n) { g_nvs[k] = std::vector<uint8_t>((const uint8_t *)b, (const uint8_t *)b + n); return n; }
  size_t putString(const char *k, const char *s) { return putBytes(k, s, strlen(s)); }
};
