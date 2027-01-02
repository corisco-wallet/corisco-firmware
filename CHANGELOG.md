# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.7](https://github.com/corisco-wallet/corisco-firmware/compare/v0.1.6...v0.1.7) - 2027-01-02

### Added

- approve a whole payment with one tap ([#37](https://github.com/corisco-wallet/corisco-firmware/pull/37))

### Fixed

- *(firmware)* close three ways around the device's own checks ([#39](https://github.com/corisco-wallet/corisco-firmware/pull/39))
- *(firmware)* turn on the noise source to create a wallet ([#38](https://github.com/corisco-wallet/corisco-firmware/pull/38))

## [0.1.6](https://github.com/corisco-wallet/corisco-firmware/compare/v0.1.5...v0.1.6) - 2026-12-31

### Added

- *(firmware)* options menu with wallet, device and about screens ([#34](https://github.com/corisco-wallet/corisco-firmware/pull/34))
- *(firmware)* tile-based layout for all screens ([#33](https://github.com/corisco-wallet/corisco-firmware/pull/33))

## [0.1.5](https://github.com/corisco-wallet/corisco-firmware/compare/v0.1.4...v0.1.5) - 2026-12-01

### Added

- *(firmware)* confirm each login on the device ([#30](https://github.com/corisco-wallet/corisco-firmware/pull/30))

### Other

- warn that flashing the full image erases the wallet ([#29](https://github.com/corisco-wallet/corisco-firmware/pull/29))

## [0.1.4](https://github.com/corisco-wallet/corisco-firmware/compare/v0.1.3...v0.1.4) - 2026-11-29

### Added

- *(protocol)* report device model and firmware version ([#26](https://github.com/corisco-wallet/corisco-firmware/pull/26))
- *(firmware)* animate working screen with spinning gear ([#25](https://github.com/corisco-wallet/corisco-firmware/pull/25))

### Other

- Feat/power button ([#24](https://github.com/corisco-wallet/corisco-firmware/pull/24))

## [0.1.3](https://github.com/corisco-wallet/corisco-firmware/compare/v0.1.2...v0.1.3) - 2026-10-31

### Added

- *(firmware)* rename confirmation setting to blind signing, default on ([#22](https://github.com/corisco-wallet/corisco-firmware/pull/22))

### Fixed

- *(firmware)* stop logging touch positions and pairing passkey to serial ([#19](https://github.com/corisco-wallet/corisco-firmware/pull/19))

### Other

- apply minimal-comment policy, add rustfmt config, fix warnings ([#20](https://github.com/corisco-wallet/corisco-firmware/pull/20))
- describe default-deny confirmation and simplify architecture ([#18](https://github.com/corisco-wallet/corisco-firmware/pull/18))

## [0.1.2](https://github.com/corisco-wallet/corisco-firmware/compare/v0.1.1...v0.1.2) - 2026-10-31

### Added

- *(firmware)* rename confirmation setting to blind signing, default on ([#22](https://github.com/corisco-wallet/corisco-firmware/pull/22))

### Fixed

- *(firmware)* stop logging touch positions and pairing passkey to serial ([#19](https://github.com/corisco-wallet/corisco-firmware/pull/19))

### Other

- apply minimal-comment policy, add rustfmt config, fix warnings ([#20](https://github.com/corisco-wallet/corisco-firmware/pull/20))

## [0.1.2](https://github.com/corisco-wallet/corisco-firmware/compare/v0.1.1...v0.1.2) - 2026-10-31

### Other

- apply minimal-comment policy, add rustfmt config, fix warnings ([#20](https://github.com/corisco-wallet/corisco-firmware/pull/20))
- describe default-deny confirmation and simplify architecture ([#18](https://github.com/corisco-wallet/corisco-firmware/pull/18))

## [0.1.2](https://github.com/corisco-wallet/corisco-firmware/compare/v0.1.1...v0.1.2) - 2026-10-13

### Fixed

- *(firmware)* default-deny signing and restrict key tweaks ([#10](https://github.com/corisco-wallet/corisco-firmware/pull/10))

### Other

- simplify readme for first-time users ([#16](https://github.com/corisco-wallet/corisco-firmware/pull/16))

## [0.1.1](https://github.com/corisco-wallet/corisco-firmware/compare/v0.1.0...v0.1.1) - 2026-10-13

### Fixed

- *(firmware)* default-deny signing and restrict key tweaks ([#10](https://github.com/corisco-wallet/corisco-firmware/pull/10))

## [0.1.1](https://github.com/corisco-wallet/corisco-firmware/compare/v0.1.0...v0.1.1) - 2026-10-13

### Fixed

- *(firmware)* default-deny signing and restrict key tweaks ([#10](https://github.com/corisco-wallet/corisco-firmware/pull/10))

## [0.1.1](https://github.com/corisco-wallet/corisco-firmware/compare/v0.1.0...v0.1.1) - 2026-10-06

### Added

- Corisco-<id> BLE name, jade-style UI and logo ([#3](https://github.com/corisco-wallet/corisco-firmware/pull/3))

### Other

- update references after renaming the firmware repo to corisco-firmware
- add an app-only firmware image that preserves NVS and document flashing releases

## [0.1.0](https://github.com/corisco-wallet/corisco-firmware/releases/tag/v0.1.0) - 2026-10-06

### Added

- Corisco-<id> BLE name, jade-style UI and logo ([#3](https://github.com/corisco-wallet/corisco-firmware/pull/3))

### Other

- update references after renaming the firmware repo to corisco-firmware
- add an app-only firmware image that preserves NVS and document flashing releases
- move corisco-android-app to its own repo
- rename signer-core to corisco-crypto-core and pin it to the v0.1.0 git tag
- readme improvements
- Split firmware into firmware-core and esp32-lilygo-t-display-s3-firmware crates
