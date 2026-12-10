#pragma once
#include "Arduino.h"
extern std::string g_racine;  // folder that stands for the flash
class File {
 public:
  FILE *f = nullptr;
  File() {}
  explicit File(FILE *x) : f(x) {}
  explicit operator bool() const { return f != nullptr; }
  size_t print(const char *s) { return fwrite(s, 1, strlen(s), f); }
  size_t print(char c) { return fwrite(&c, 1, 1, f); }
  size_t size() { long p = ftell(f); fseek(f, 0, SEEK_END); long s = ftell(f); fseek(f, p, SEEK_SET); return (size_t)s; }
  bool seek(size_t p) { return fseek(f, (long)p, SEEK_SET) == 0; }
  size_t read(uint8_t *b, size_t n) { return fread(b, 1, n, f); }
  int read() { return fgetc(f); }
  int available() { int c = fgetc(f); if (c == EOF) return 0; ungetc(c, f); return 1; }
  void close() { if (f) fclose(f); f = nullptr; }
};
class FakeLittleFS {
 public:
  bool begin(bool) { return true; }
  File open(const char *p, const char *mode) {
    std::string chemin = g_racine + p;
    const char *m = strcmp(mode, "a") == 0 ? "ab" : "rb";
    return File(fopen(chemin.c_str(), m));
  }
};
extern FakeLittleFS LittleFS;
