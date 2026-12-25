# unPro Sio firmware

This channel distributes signed **Sio ESP32-S3 thermostat** application updates.
The separate ESP32-C3 receiver uses different firmware.

The thermostat discovers updates through the [stable manifest](https://raw.githubusercontent.com/pakura/unpro-sio-releases/stable/version.json).
It downloads `firmware/<version>.bin` from `main` only after approval.
The matching files are also available under [Releases](https://github.com/pakura/unpro-sio-releases/releases).

## Publishing

Build and sign in the private development workspace. Push both the signed
`version.json` and its matching new `firmware/X.Y.Z.bin` to `main`.
Use a strictly increasing numeric version and retain previous binaries.
The workflow verifies the signature, SHA-256, application name, board and
embedded version. It publishes a GitHub release before advancing `stable`.
The signing key stays offline. Only the public verification key belongs here.

To verify a checkout locally, run `python3 -B verify.py` with the Python
`cryptography` package installed. The manifest signature is P-256 ECDSA with
SHA-256 over UTF-8 `device\nversion\nsize\nsha256\n`, with each field replaced
by its value and each `\n` representing one LF byte. The signature encodes
the two 32-byte integers consecutively as lowercase hexadecimal.
