# Corisco firmware

<p align="center">
  <img src="https://raw.githubusercontent.com/corisco-wallet/.github/main/profile/images/firmware-esp-screen.jpg" height="420" alt="Corisco hardware signer">
</p>

The firmware for Corisco, a self-custodial Lightning wallet whose keys live
on a small ESP32-S3 device instead of your phone. The keys never leave it,
and with blind signing turned off (Options > Signing; on by default while
this is in beta) every payment is confirmed on the device's own screen.

Built on [Spark](https://www.spark.money/)'s FROST-based threshold
signing protocol.

## Try it

> [!WARNING]
> These steps are for a new device. On a device that already has a wallet they
> erase its seed, PIN and pairing; follow [updating](esp32-lilygo-t-display-s3-firmware/README.md#updating) instead.

You need a [LilyGo T-Display-S3](https://github.com/Xinyuan-LilyGO/T-Display-S3),
a USB data cable and [Rust](https://rustup.rs) (only to install the flashing tool).

1. Download `esp32-lilygo-t-display-s3-firmware-vX.Y.Z.bin` (the one without `-app`) from the [latest release](https://github.com/corisco-wallet/corisco-firmware/releases/latest).
2. Plug in the device and flash it, replacing `vX.Y.Z` with the version you downloaded:

   ```bash
   cargo install espflash
   espflash write-bin 0x0 esp32-lilygo-t-display-s3-firmware-vX.Y.Z.bin
   espflash reset
   ```

3. On the device, create a wallet and set a PIN. **Write down your recovery words.**
4. Install the [Corisco app](https://github.com/corisco-wallet/corisco-android-app/releases/latest) and pair with `Corisco-<id>`.

To try a payment without real funds, see [`docs/testing.md`](docs/testing.md).

## How it works

```mermaid
flowchart LR
    subgraph Phone["Corisco app (corisco-android-app repo)"]
        SDK["Spark SDK"]
        Signer["BleHardwareSigner"]
        SDK <--> Signer
    end
    subgraph Device["ESP32 signer (esp32-lilygo-t-display-s3-firmware/)"]
        BLE["firmware-core: ble.rs GATT service"]
        Core["corisco-crypto-core (FROST / BIP32)"]
        Roots["Private keys -- RAM only"]
        BLE <--> Core
        Core <--> Roots
    end
    Net["Spark Operators / Lightning network"]

    Signer <-- "BLE (bonded, encrypted)" --> BLE
    SDK <-- "gRPC" --> Net
```

The hard invariant: **private key material never leaves the ESP32.** The
signing logic itself lives in a separate crate,
[crypto-core](https://github.com/corisco-wallet/crypto-core), pulled in by
`firmware-core` as a dependency.

See [`docs/architecture.md`](docs/architecture.md) for the full
receive/send/sign walkthrough, request by request.

## For developers

| Path | What |
|---|---|
| `firmware-core/` | Board-agnostic firmware logic shared across ESP32/ESP-IDF boards: BLE GATT signing protocol, PIN-encrypted seed storage, RNG, Slint platform glue |
| `esp32-lilygo-t-display-s3-firmware/` | Rust firmware for the LilyGo T-Display-S3: display/touch drivers, on-device confirmation UI, boot sequence -- depends on `firmware-core` |
| `corisco-policy/` | What the device signs without asking again: reads invoices and transactions, checks them against the approved payment; host-buildable, no ESP deps |
| `corisco-protocol/` | BLE wire protocol (postcard `Request`/`Response`, UUIDs, `PROTOCOL_VERSION`); host-buildable, no ESP deps |
| `protocol/` | `vectors.json`: golden wire vectors the mobile app is tested against |
| `docs/` | Architecture walkthrough and test-wallet notes |

Build instructions: [`esp32-lilygo-t-display-s3-firmware/README.md`](esp32-lilygo-t-display-s3-firmware/README.md#build-from-source).

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Security-relevant reports
(anything that looks like a real vulnerability, not just a bug) should
follow this org's `SECURITY.md` instead of a public issue.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
