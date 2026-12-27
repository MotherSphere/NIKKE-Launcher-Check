# Changelog

## [0.7.1](https://github.com/MotherSphere/NIKKE-Launcher-Check/compare/v0.7.0...v0.7.1) (2026-12-27)


### Fixes

* recognize the launcher update that uses nikke-global.com ([69ab8d2](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/69ab8d2adfcf379cad688e66a87fb05739cb5399))


### Documentation

* describe the launcher update and the new December result ([c7a9be5](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/c7a9be571daefea9eb190486226568fcd8ad811f))

## [0.7.0](https://github.com/MotherSphere/NIKKE-Launcher-Check/compare/v0.6.0...v0.7.0) (2026-12-27)


### Features

* add the December 2026 check next to the November one ([7a1f654](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/7a1f654b7ab388c30c54908fe724770a9e2ac857))


### Documentation

* describe the December 2026 check ([a9f67b5](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/a9f67b54d645d0570139f1856c1734f520b2f2cf))
* describe the SignPath signing and how to verify the attestation ([93457e7](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/93457e7b0fd5e8f0a3f324ca8100d95e7eb6dd22))

## [0.6.0](https://github.com/MotherSphere/NIKKE-Launcher-Check/compare/v0.5.2...v0.6.0) (2026-11-07)


### Features

* recognize payload build 6ae4f146 (Oct 30 19:34:30 GMT) ([67ae59b](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/67ae59bc719fd9ba37361fce0c4a58a7a568c697))


### Documentation

* add the code signing policy that SignPath Foundation requires ([ee19c13](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/ee19c1381c23b2c4c0f69c51e95f88952a63dd84))
* explain the antivirus false positives at the top of the README ([b7b7c08](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/b7b7c08ee3cafc7aa2dbf36361aa075484f02d4b))
* say that a code signing request with the SignPath Foundation is under way ([a18cb0f](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/a18cb0f30ecfb13d081d18e5fdd2e2b5b25ddb1c))
* warn in red that Defender can quarantine nikke-check ([77208d5](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/77208d5511400ade92461ca13e9f9f25bc372fd8))

## [0.5.2](https://github.com/MotherSphere/NIKKE-Launcher-Check/compare/v0.5.1...v0.5.2) (2026-11-04)


### Fixes

* **i18n:** rewrite 247 Korean texts in natural Korean ([96c69f4](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/96c69f493e9fd5746773ccf226a5cbf7f7d68a9f))
* **scan:** count only k2f- and k2f_ files in Temp ([435ea38](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/435ea38ada82ea6325b4a789fb32423bb91fbeb7))
* **scan:** quote a startup failed line only when it ends an agent run ([4fa775d](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/4fa775de9627d09da9d90636ba1c76c8c5de8dc7))
* **scan:** recognize the Google Play Games launcher, nikke_launcher_google.exe ([2aba144](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/2aba14446b6ba089447fff6c6bfb8ba3fdec0e48))
* **scan:** show when the agent loaded but its startup failed ([107ae39](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/107ae396a7b851acf0ad5ae0e7c2d085c593293a))


### Documentation

* correct the DLL folder and the CDN state ([5cb1ad2](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/5cb1ad204ddcb0007dd6ae5ab23245f7fe3f7738))

## [0.5.1](https://github.com/MotherSphere/NIKKE-Launcher-Check/compare/v0.5.0...v0.5.1) (2026-11-04)


### Fixes

* **scan:** check the Google Play Games launcher data folder, nikke_launcher_google ([8aee685](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/8aee685f7504c6e9339b5e86631429f7f15ec03c))

## [0.5.0](https://github.com/MotherSphere/NIKKE-Launcher-Check/compare/v0.4.1...v0.5.0) (2026-11-04)


### Features

* advise deleting tbs_cache after Level Infinite's fix, and give firewalld and nftables commands ([570d8a0](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/570d8a0cd42f00d2c11a507f2cb494c2d137cb4d))
* **scan:** read the launcher's login browser profile (AppData\Local\CEF\User Data) ([570d8a0](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/570d8a0cd42f00d2c11a507f2cb494c2d137cb4d))
* **ui:** put a large "See what to do (N steps)" button under the verdict and ask before closing when the steps were never opened ([570d8a0](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/570d8a0cd42f00d2c11a507f2cb494c2d137cb4d))
* **ui:** translate the tool into 15 languages and follow the system language ([2c2e01e](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/2c2e01ee8401bc244e8ba69133044a9773ebeeaf))


### Fixes

* **scan:** report a running launcher as critical only when the scan also finds a sign of the agent ([570d8a0](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/570d8a0cd42f00d2c11a507f2cb494c2d137cb4d))

## [0.4.1](https://github.com/MotherSphere/NIKKE-Launcher-Check/compare/v0.4.0...v0.4.1) (2026-11-04)


### Fixes

* **scan:** count an agent download only when it finished, and know two more builds ([51926a2](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/51926a2944e6a0c7bd696f5f1691c2475c5f64c0))
* **scan:** read compressed LevelDB tables when looking for the agent state ([8a823d5](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/8a823d59e4d32358173197e64ea0b209650feb32))

## [0.4.0](https://github.com/MotherSphere/NIKKE-Launcher-Check/compare/v0.3.0...v0.4.0) (2026-11-04)


### Features

* **scan:** make the computer scan quick and keep the full scan as an option ([d3c0aab](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/d3c0aab029aecc4c746328207405de6e21bbae4b))


### Fixes

* **scan:** know the fifth payload build and the Oct 23 agent start ([af2db1c](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/af2db1c63d7a16c4be6862c263bb31a13780a977))


### Documentation

* describe the quick scan and the full scan ([9d23022](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/9d23022be86d2b28aad6b38d793897047d09d14f))

## [0.3.0](https://github.com/MotherSphere/NIKKE-Launcher-Check/compare/v0.2.1...v0.3.0) (2026-11-04)


### Features

* **scan:** find more traces of the agent and of its Chrome DLL ([9e9efe2](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/9e9efe242dc7d3a422d9eec4df052674a1803d54))
* **ui:** guide players through what was found and what to do ([a2d5af0](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/a2d5af093c1b60049f548b384ca4aeb815b6526d))
* **ui:** show MotherSphere with a short hint on the start and steps screens ([de42825](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/de428252691fca13b6fd45b8b1fdee10d0c71f54))


### Fixes

* **scan:** rate a log that names only insightjs as a warning ([082d130](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/082d13069b3d2aae045d61c64fea27d7f1013915))
* **ui:** skip OpenGL on Windows so AMD's driver cannot crash the window ([b2eda50](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/b2eda50727702895122334756f76ebc2badcd64d))


### Documentation

* describe the three tabs, the new checks and the report redaction ([257a1c7](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/257a1c7c9578752fafb5cfc5f9b360a1fd56fb8e))
* the Chrome DLL does not need Chrome; add the second IP and the fourth build ([8eda540](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/8eda540c218eee8503973271783540b476c74cda))

## [0.2.1](https://github.com/MotherSphere/NIKKE-Launcher-Check/compare/v0.2.0...v0.2.1) (2026-11-03)


### Fixes

* **report:** date the agent from October 24 and fix the DLL removal order ([1772cfd](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/1772cfde64ca79285a58b4de91bb9d8128f4e24e))


### Documentation

* add vue-bucket.min.js, the October 24 agent starts, payload builds and the Chrome DLL ([8b867b2](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/8b867b205af5ed5aff3fb4200b54d8bc0ce0fc1b))
* note that drives mounted in a folder are not walked on Windows ([f1e0acd](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/f1e0acdee6d0ce11cc30341409b4adf9f1c1f9a8))

## [0.2.0](https://github.com/MotherSphere/NIKKE-Launcher-Check/compare/v0.1.0...v0.2.0) (2026-11-03)


### Features

* **scan:** search the whole computer with no depth limit ([3679171](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/3679171326a048a1b47b4bbc001105c40a35f0f4))


### Fixes

* show the window for any item dropped on the .exe ([cc25533](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/cc25533966f178434224aa1949c00f0542817d3d))


### Documentation

* split the README into a docs/ folder and add screenshots ([5741c61](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/5741c61e422eced55c5774344109d96f688d5ce5))

## 0.1.0 (2026-11-03)


### Features

* add read-only scanner for NIKKE launcher compromise traces ([75e5054](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/75e50544e4123986c1b818bd88c44bfe9f864223))
* **ui:** add a scan screen with live progress, Stop and folder drop ([0a70778](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/0a70778cb28e8921975debd626fca16a7d0d7f78))


### Fixes

* **discovery:** find more profiles and installs, skip network mounts ([0388d40](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/0388d40dc6f798b126c4df45178e642a271beb5b))
* **report:** correct the dates, the file count and the debug.log advice ([054b590](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/054b590f34d8555ad9c56bba833c37a24b4217d5))
* **scan:** tighten detection rules and label log times ([76276c3](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/76276c3d5bd28a73894e8a3b99e000fabdfbc8d7))
* **ui:** show hosts status per domain and drop stale scan results ([8bdc703](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/8bdc703a1bf65c5075067583589060fa71e0b48f))


### Documentation

* add README ([b6abee9](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/b6abee96209813a258e57ce2cd17a787db459f06))
* describe the new checks, discovery rules and download steps ([d1ba5bb](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/d1ba5bb1a02d6889e4fc06d145bbba90659fa4eb))
* describe the new window, the third CDN file and the release files ([9f613f3](https://github.com/MotherSphere/NIKKE-Launcher-Check/commit/9f613f3ce5a3b3eb1655c583a971c829ae2617f2))
