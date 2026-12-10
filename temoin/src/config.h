// Sanad witness logger: settings.
#pragma once

// ---------- LoRa RA-02 (same wiring as the Sanad relay) ----------
// If you wire it like the belt instead, use RST 15 and DIO0 36.
#define LORA_SCK 18
#define LORA_MISO 19
#define LORA_MOSI 23
#define LORA_NSS 5
#define LORA_RST 14
#define LORA_DIO0 26

// Must match the belts and the relay (see the Sanad README).
#define LORA_FREQ 433E6
#define LORA_SF 9
#define LORA_SYNC 0x5A

// ---------- GPS NEO-6M (optional, gives the UTC time) ----------
#define AVEC_GPS 1
#define GPS_RX 16  // ESP32 pin that receives the GPS TX
#define GPS_TX 17  // not used by the NEO-6M, can stay unconnected
#define GPS_BAUD 9600

// ---------- Other ----------
#define LED_TEMOIN 2  // on-board LED: short flash for each new record
#define FICHIER_REGISTRE "/registre.log"

// 0: keep only accident messages (CHUTE, SOS, FIN and the leader's VU, FERME, BIP).
// 1: also keep heartbeats and posture summaries (VIE, BILAN). Not recommended:
//    Sanad keeps posture data on the belt, for the worker only.
#define JOURNALISER_TOUT 0
