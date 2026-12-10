# Sanad witness log (سند)

A signed accident log for [Sanad](https://github.com/henichahd/Sanad). Nothing in the Sanad belt, relay or app changes.

- **`temoin/`**: firmware for a separate ESP32 + LoRa RA-02 (same wiring as the Sanad relay). It listens to the belts and the relay, never transmits, and keeps only accident messages (slip, SOS, "I'm OK", "On my way", ring, close). Each record is chained to the previous one (SHA-256) and signed (ECDSA P-256) with a key created inside the witness.
- **`verificateur/`**: a web page in Arabic or French, styled like the leader app. It reads the log, checks every record, shows one card per event and prints an event record to support a work-accident declaration. Nothing to install: open `verificateur/index.html`.
- **`tests/`**: runs the real firmware on a PC and checks its logs with the page's code (`bash tests/run_tests.sh`).

## Demo without the board

Open the page, then **Démarrer un témoin simulé** → **Jouer une journée**. Try **Démo : modifier un enregistrement** (the change is caught) and **Attaque : effacer les 2 derniers** (the gap is reported).

## With the board

1. Open `temoin/` in VS Code with PlatformIO, then Upload.
2. In the serial monitor, type `k` and write down the key fingerprint when the witness is handed over.
3. To check a log: plug the witness in, open the page in Chrome or Edge, press **Lire le témoin (USB)** (قراءة الشاهد).

Serial commands: `k` key, `l` print log, `v` check, `t <epoch>` set time, `s <message>` simulated message.

## Limits

The witness only logs what it hears by radio. Sanad radio messages are not authenticated, and the motion signal is not sent by radio. The log supports a declaration; it is not automatic legal proof.
