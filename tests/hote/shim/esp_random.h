#pragma once
#include <stdio.h>
#include <stdlib.h>
inline void esp_fill_random(void *b, size_t n) { FILE *f = fopen("/dev/urandom", "rb"); if (fread(b, 1, n, f) != n) abort(); fclose(f); }
