#pragma once
#include "Arduino.h"
// No GPS on the PC: the time always comes from the "t" command.
struct FakeDate { bool isValid() { return false; } int year() { return 0; } int month() { return 0; } int day() { return 0; } };
struct FakeTime { bool isValid() { return false; } int hour() { return 0; } int minute() { return 0; } int second() { return 0; } uint32_t age() { return 0xFFFFFFFF; } };
class TinyGPSPlus { public: FakeDate date; FakeTime time; bool encode(char) { return false; } };
