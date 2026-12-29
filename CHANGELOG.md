# Changelog

## [0.1.2](https://github.com/juninatt/barcode-bouncer/compare/v0.1.1...v0.1.2) (2026-12-29)


### Bug Fixes

* **decode:** reject images that crash the reader ([51df71d](https://github.com/juninatt/barcode-bouncer/commit/51df71d00e34dc27532e5a2e3f834b8f030e1a74))
* **ticket:** accept empty compressed data ([49a91e5](https://github.com/juninatt/barcode-bouncer/commit/49a91e5db609a2053e1fab24d61f42f238c83ed4))

## [0.1.1](https://github.com/juninatt/barcode-bouncer/compare/v0.1.0...v0.1.1) (2026-12-22)


### Bug Fixes

* **deps:** exclude zxing's command-line dependency ([c4215d7](https://github.com/juninatt/barcode-bouncer/commit/c4215d7fde4da075d0a9dcdd69c192e0db830a4f))


### Documentation

* **decisions:** record packaging decisions ([c15a7b4](https://github.com/juninatt/barcode-bouncer/commit/c15a7b45ae4405325f00b7c2f31e6bbcdcacedd8))
* **readme:** document running with docker ([be58b95](https://github.com/juninatt/barcode-bouncer/commit/be58b95722105301ff427ff51c55d3ca8daaddcf))

## 0.1.0 (2026-12-02)


### Features

* **analysis:** add payload analyzer ([564ae0f](https://github.com/juninatt/barcode-bouncer/commit/564ae0f544dcf62fcacc1b9b2bfcdbdd6b71af84))
* **analysis:** classify risky uri schemes ([0f9a0fa](https://github.com/juninatt/barcode-bouncer/commit/0f9a0fa901958993dae0f7acf7a2ec61b59569df))
* **analysis:** detect deceptive urls ([b312437](https://github.com/juninatt/barcode-bouncer/commit/b312437804e911c304fa8b6e3d3f364c4d47a599))
* **analysis:** detect injection patterns ([55e8760](https://github.com/juninatt/barcode-bouncer/commit/55e8760a959caa66dd7094cfaca712f3bedb299b))
* **analysis:** detect unicode spoofing ([91aeaa4](https://github.com/juninatt/barcode-bouncer/commit/91aeaa463e006b114240b180f90e0471a98e754e))
* **analysis:** flag control characters ([dc3c133](https://github.com/juninatt/barcode-bouncer/commit/dc3c13300c09b2b49892a22d31b1c36e2072b745))
* **analysis:** flag personal data ([15c5a5a](https://github.com/juninatt/barcode-bouncer/commit/15c5a5a359e382309ca90a517385fcda3be1c2f3))
* **cli:** add command-line report ([c83c81e](https://github.com/juninatt/barcode-bouncer/commit/c83c81ed27afdd71b96de128d2a6cba574509ae0))
* **decode:** decode qr and aztec images ([b26c8eb](https://github.com/juninatt/barcode-bouncer/commit/b26c8ebb82a23d5fc0e7cb4a1053e4e70b9947cd))
* **model:** add payload and finding model ([94695a8](https://github.com/juninatt/barcode-bouncer/commit/94695a8ee6b9395c7c5e5e6b5c88de02c842aca4))
* **text:** add ascii-only lower-casing ([f226c2c](https://github.com/juninatt/barcode-bouncer/commit/f226c2cb1e160b7ab2df16926f5e94f049284f6d))
* **text:** add terminal-safe text escaping ([a30aff8](https://github.com/juninatt/barcode-bouncer/commit/a30aff84f12f6d185c25473b68cdbc68d64488ca))
* **ticket:** add size-bounded zlib inflater ([ff6806e](https://github.com/juninatt/barcode-bouncer/commit/ff6806ec92b34acea404abdbd87c2d868caa171b))
* **ticket:** parse uic 918.3 tickets ([22511e1](https://github.com/juninatt/barcode-bouncer/commit/22511e1eea1b97b8e5ecddc5266cff68f3fdd03c))


### Documentation

* **decisions:** record design decisions ([a1f40ba](https://github.com/juninatt/barcode-bouncer/commit/a1f40ba112afb14169c294177aee3d5b504edf71))
* **license:** add MIT license ([137e3e8](https://github.com/juninatt/barcode-bouncer/commit/137e3e854ab930198c7b3be6adfacc6ae140f43d))
* **readme:** describe usage and checks ([0917d78](https://github.com/juninatt/barcode-bouncer/commit/0917d78ce06d201e78ae64ffbe33ed276612e2ee))
* **security:** add security policy ([70ad261](https://github.com/juninatt/barcode-bouncer/commit/70ad261343be445c3fd246e9d447684e92ed8acb))
