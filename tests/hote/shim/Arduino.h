// Minimal Arduino stand-in so the witness firmware runs on a PC for tests.
#pragma once
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <string>
#include <deque>
#define HIGH 1
#define LOW 0
#define OUTPUT 1
#define SERIAL_8N1 0
extern uint32_t g_millis;
inline uint32_t millis() { return g_millis; }
inline void delay(uint32_t ms) { g_millis += ms; }
inline void pinMode(int, int) {}
inline void digitalWrite(int, int) {}
class FakeSerial {
 public:
  std::string sortie;          // everything printed
  std::deque<char> entree;     // what the "user" types
  void begin(unsigned long, int = 0, int = 0, int = 0) {}
  int available() { return (int)entree.size(); }
  int read() { if (entree.empty()) return -1; char c = entree.front(); entree.pop_front(); return (unsigned char)c; }
  size_t print(const char *s) { sortie += s; fputs(s, stdout); return strlen(s); }
  size_t print(char c) { char b[2] = {c, 0}; return print(b); }
  size_t println(const char *s = "") { size_t n = print(s); print("\n"); return n + 1; }
  size_t printf(const char *f, ...) { char b[1024]; va_list a; va_start(a, f); vsnprintf(b, sizeof b, f, a); va_end(a); return print(b); }
  void taper(const char *s) { while (*s) entree.push_back(*s++); entree.push_back('\n'); }
};
extern FakeSerial Serial;
extern FakeSerial Serial2;
