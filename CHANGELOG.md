# Changelog

## [0.8.0](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.7.0...v0.8.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* **collector:** scale optical metrics to the units they're named for ([#307](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/307))

### Bug Fixes

* **client:** accept numbers sent as either JSON numbers or strings ([#304](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/304)) ([7e9ad8d](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/7e9ad8ddd9b572839211f85852fcf5d8342564d7)), refs [#287](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/287)
* **collector:** scale optical metrics to the units they're named for ([#307](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/307)) ([fc7143c](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/fc7143c9ab08e8f5784211eea861653ceac86bd6)), refs [#305](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/305)
* **gomod:** update opentelemetry-go monorepo to v1.48.0 ([#294](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/294)) ([b2855db](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/b2855db1bb925d368e65a16a66d8e56d7fdad207))
* **gomod:** update opentelemetry-go-contrib monorepo to v0.73.0 ([#297](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/297)) ([7fbab7f](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/7fbab7faa7346e8c5f036db62d7ac9ccd9f6bd61))
* start up when trace resource detection is incomplete ([#306](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/306)) ([54561ba](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/54561ba2b7aa5e6a4dae1ec41d46c53de73d1832))

## [0.7.0](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.6.0...v0.7.0) (2026-12-08)


### Features

* **watchdog:** decide when to reboot from the device's WAN status, and export metrics ([#283](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/283)) ([7c2f8e0](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/7c2f8e0b84def671e1d2f7d9b9c444b429bb1b7b))

## [0.6.0](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.5.2...v0.6.0) (2026-11-19)


### Features

* add --version flag, and report the build's version in traces ([#263](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/263)) ([910af65](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/910af65e712bf018c78832a48292edb69149ddfc))
* **watchdog:** add --version flag ([#265](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/265)) ([2d0fc81](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/2d0fc81f1db714bb5dde104aa544521bc806b106))


### Dependencies

* build with Go 1.27.4 via a toolchain directive ([#278](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/278)) ([af7c32e](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/af7c32e257f5f2437c7fd051f3fbd1afe4e2fc91))

## [0.5.2](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.5.1...v0.5.2) (2026-10-21)


### Bug Fixes

* **gomod:** update module github.com/prometheus/common to v0.72.1 ([#249](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/249)) ([31b42f0](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/31b42f0eb083459d715076c0015c9511db185e12))


### Dependencies

* update Go to 1.27.3 ([#252](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/252)) ([cce0136](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/cce0136a01c778b92287f98a70303935d0aa26bd))

## [0.5.1](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.5.0...v0.5.1) (2026-10-17)


### Bug Fixes

* **collector:** don't fail the scrape when resource usage is unavailable ([#246](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/246)) ([22569c6](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/22569c69600f688e9848244ef6ec173ed4a69e3c)), closes [#143](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/143)
* **dashboard:** add missing closing paren to Ethernet Bandwidth title ([#247](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/247)) ([5f47695](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/5f47695daf568ba8a61a899e69c32ef317eb8309)), closes [#206](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/206)


### Documentation

* add firmware 2.14.1 to the compatibility table ([#248](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/248)) ([4c951fb](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/4c951fb9a50c6d4a91ae56613d8aa56f4e9629d6))


### Dependencies

* **go:** bump github.com/prometheus/client_golang from 1.24.1 to 1.25.0 ([#234](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/234)) ([5f25625](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/5f256251d823b14d8126029c85aeacebe3b39fd5))
* **go:** bump go directive to 1.27.2 ([#245](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/245)) ([bc6561e](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/bc6561ef07bdd7266f5163e005c8959ac5a239fb))
* **go:** bump the otel group across 1 directory with 6 updates ([#233](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/233)) ([02d8bcc](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/02d8bcc07bba8bec7133ff44d4a76dee4af13a9d))

## [0.5.0](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.4.0...v0.5.0) (2026-09-21)


### Features

* **watchdog:** add a watchdog that reboots the device when its WAN drops ([#226](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/226)) ([7972a03](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/7972a03ecb60fda6d1f7aea430b1c1759c417155))


### Bug Fixes

* **ci:** log in to Docker Hub before pushing to it ([#230](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/230)) ([50abc2c](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/50abc2c150360a314264b10c0aae5e2930d440f7))
* misc JSON handling bugs on Sagemcom F@st 5690 ([#219](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/219)) ([d59e5f0](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/d59e5f041b0794e3a3f12247834b75e91a381fb9))
* **watchdog:** don't log probes cancelled by a faster target ([#229](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/229)) ([6184c73](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/6184c73725eb35d56ca167dbddf86d1d6e0847eb))


### Dependencies

* **actions:** bump docker/login-action from 4 to 4.5.2 ([#218](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/218)) ([4900d28](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/4900d2853a1559691415a8fed7371cbdb3d18441))
* **actions:** bump docker/login-action from 4.5.2 to 4.6.0 ([#220](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/220)) ([bf6e665](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/bf6e6652d7de85b54bbcc9a721dba4f3e87f86d1))
* **actions:** bump googleapis/release-please-action from 4 to 5 ([#198](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/198)) ([c53e74e](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/c53e74e093d0c075cac2d7f0712b9aa8e4a45e7d))
* **actions:** bump the actions group across 1 directory with 3 updates ([#214](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/214)) ([9f579d2](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/9f579d22eebed4be94b1717ed2d9733d3c75a02e))
* **actions:** bump webiny/action-conventional-commits ([#199](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/199)) ([25cd5e2](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/25cd5e2e7b0b242fadf35bf0a0cb004a15d93413))
* **docker:** bump alpine from 3.23 to 3.24 ([#207](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/207)) ([24f20d3](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/24f20d38c6466f1fdf9905db90dd9e7ac1735d0a))
* **go:** bump github.com/prometheus/client_golang from 1.23.2 to 1.24.1 ([#216](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/216)) ([2ce9b3b](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/2ce9b3b6b7b4c52fe7bca2385f09dec27d4db7de))
* **go:** bump github.com/prometheus/common from 0.70.1 to 0.71.0 ([#225](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/225)) ([b0c5468](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/b0c5468c8c2e5c3ed156bcdce15f61083f534695))
* **go:** bump google.golang.org/grpc from 1.80.0 to 1.82.1 ([#217](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/217)) ([93fc6c5](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/93fc6c5760b35a8601f387bbc6069d8a077ade56))
* **go:** bump google.golang.org/grpc from 1.83.0 to 1.83.2 ([#228](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/228)) ([f694e2b](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/f694e2bae0ad86455f0cbb0df2d5b3b215ecceab))
* **go:** bump the otel group across 1 directory with 6 updates ([#193](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/193)) ([a520a60](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/a520a60011f5fa7600da9d9ddd4c2b9d612f1254))
* **go:** bump the otel group across 1 directory with 6 updates ([#202](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/202)) ([4f76707](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/4f7670764017711d3bd922eff1965526a6662306))
* **go:** bump the otel group across 1 directory with 6 updates ([#223](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/223)) ([e6efbba](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/e6efbbad138ef94d5b5430d52a5fb302de87e6de))

## [0.4.0](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.3.3...v0.4.0) (2026-03-19)


### Features

* add lite scraper implementation with limited values ([#176](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/176)) ([51dc566](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/51dc566f4f8ab8cc7cea959784beae5fa3594309))


### Bug Fixes

* **ci:** skip docker logins on PRs ([#190](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/190)) ([a48439e](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/a48439e31d479def2f9a83b7a42ead79355b13a7))


### Dependencies

* **actions:** bump actions/create-github-app-token in the actions group ([#188](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/188)) ([335f7a2](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/335f7a29dfe3c7bd26549ad3bb6595056606f29b))
* **actions:** Bump docker/login-action from 3 to 4 ([#182](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/182)) ([9444521](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/944452198fb5ff20fb4a24c4a8b383f537f9d67c))
* **actions:** Bump docker/setup-buildx-action from 3 to 4 ([#184](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/184)) ([43218e4](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/43218e475ab5b81de2170f1db3fc59fd3c817402))
* **actions:** Bump docker/setup-qemu-action from 3 to 4 ([#183](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/183)) ([2eb7eb9](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/2eb7eb92ff7eacf595e3be0b25325b9dac5a6bd7))
* **actions:** Bump webiny/action-conventional-commits ([#178](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/178)) ([997d3cc](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/997d3ccb6959edb32225ca3e48832cad86b480fb))
* **docker:** Bump golang from 1.25-alpine to 1.26-alpine ([#180](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/180)) ([f565c59](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/f565c599b25f6adffce71d2ef84f769e08291bfa))
* **go:** bump google.golang.org/grpc from 1.79.2 to 1.79.3 ([#189](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/189)) ([f7f4f9a](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/f7f4f9aec8c274b34b270af9ccd495cb409164c1))
* **go:** Bump the otel group with 6 updates ([#179](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/179)) ([3a77804](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/3a7780457da2db1fcf7d86604afd7042376ae6a5))
* **go:** bump the otel group with 6 updates ([#187](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/187)) ([0cc45bb](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/0cc45bb10cb99422f16d91afeb006feebaaba921))

## [0.3.3](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.3.2...v0.3.3) (2026-01-06)


### Bug Fixes

* **lint:** Various lint fixes ([#174](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/174)) ([b90ecb8](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/b90ecb8af6095033339b7a10f9f5467786f17b2c))


### Documentation

* use correct path to install binary with go install ([#175](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/175)) ([258da3f](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/258da3fde45e77cc99c21984d396cc17d114bb63))


### Dependencies

* **actions:** Bump golangci/golangci-lint-action from 8 to 9 ([#169](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/169)) ([577c950](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/577c9500cae3d5e524fe55f65fd17dadcff60332))
* **actions:** Bump the actions group across 1 directory with 3 updates ([#164](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/164)) ([bec3507](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/bec350743b9e7bdf3942d9b101029836d252860a))
* **docker:** Bump alpine from 3.22 to 3.23 ([#172](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/172)) ([4de5351](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/4de5351e929768f314faa18be2ea076f5afc7828))
* **docker:** Bump golang from 1.24-alpine to 1.25-alpine ([#160](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/160)) ([f6bc248](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/f6bc2484f40d22f9d1eafecb1affe463195e983d))
* **go:** Bump github.com/prometheus/common from 0.65.0 to 0.67.5 ([#177](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/177)) ([f729a91](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/f729a91f21f29d25665bbec69dcfe6ec258f350c))
* **go:** Bump the otel group with 6 updates ([#161](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/161)) ([5ea433c](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/5ea433ce0cee232c41a7d143eb3c270fdfc5245d))

## [0.3.2](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.3.1...v0.3.2) (2025-07-13)


### Dependencies

* **docker:** Bump alpine from 3.21 to 3.22 ([#155](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/155)) ([6d99cd2](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/6d99cd2a133c0591a72ee7fe94ea6f7d4d6c5543))
* **go:** Bump github.com/prometheus/client_golang from 1.21.1 to 1.22.0 ([#149](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/149)) ([35765ce](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/35765ce7a44c815a4a0f062e4d8f1920f5362da8))
* **go:** Bump github.com/prometheus/common from 0.64.0 to 0.65.0 ([#156](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/156)) ([282acc1](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/282acc196d22dfe438202b5e93f8f26f2cd60f02))
* **go:** Bump the otel group across 1 directory with 6 updates ([#154](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/154)) ([7e18bba](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/7e18bba05813bd439f1bae899d033d9266d32ce2))
* **go:** Bump the otel group with 6 updates ([#157](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/157)) ([568e553](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/568e553e436198abab5688e53d86e4c63bb0895b))

## [0.3.1](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.3.0...v0.3.1) (2025-04-07)


### Bug Fixes

* **types:** Ignore SetIPTVInterface which can't be marshaled ([#145](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/145)) ([4b727cf](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/4b727cf6d9e32ac6173d374671acfe473e6c81eb))


### Documentation

* Add section about compatibility to README ([#147](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/147)) ([1798f89](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/1798f89639cfe54439072d5dfe68583fb0a679a8))


### Dependencies

* **actions:** Bump actions/create-github-app-token in the actions group ([#144](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/144)) ([b6c3d88](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/b6c3d884db1484578fb7c40e56697e779ed887ed))
* **go:** Bump github.com/prometheus/common from 0.62.0 to 0.63.0 ([#142](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/142)) ([78f6191](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/78f6191a5813a6fa124aee395103968c8bc3721e))
* **go:** Bump golang.org/x/net from 0.35.0 to 0.36.0 ([#141](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/141)) ([968e581](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/968e581a2c8a5c446ab9b76d7f269456eea572fd))

## [0.3.0](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.2.1...v0.3.0) (2025-03-07)


### Features

* **metrics:** Add traceID exemplar to scrape duration histogram ([#121](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/121)) ([9dff72a](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/9dff72affc05a789a8bdf7766837f2a91af73e1f))


### Dependencies

* **docker:** Bump golang from 1.23-alpine to 1.24-alpine ([#130](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/130)) ([a2faeaa](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/a2faeaaa87697fd2bd3cce77319b8e82647d11f0))
* **go:** Bump the otel group with 6 updates ([#140](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/140)) ([aa19d09](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/aa19d09a05fd2941983ac551c9f7363436996283))

## [0.2.1](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.2.0...v0.2.1) (2024-12-23)


### Bug Fixes

* **types:** Correct field order breaking requests ([#119](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/119)) ([7e9ef44](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/7e9ef4438e368e933d1731cd3af6a708f44e8cf3))

## [0.2.0](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.1.4...v0.2.0) (2024-12-21)


### Features

* **traces:** Use autoexport to configure OTel exporter ([#116](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/116)) ([bcbc8bc](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/bcbc8bc19eec12679f7c5b8e0c035ab6ab2db719))

## [0.1.4](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.1.3...v0.1.4) (2024-12-16)


### Dependencies

* **docker:** Bump alpine from 3.20 to 3.21 ([#107](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/107)) ([3157825](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/3157825ff6f7159953d74412984331f5126ecf80))
* **go:** Bump github.com/prometheus/common from 0.60.1 to 0.61.0 ([#106](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/106)) ([dce11aa](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/dce11aaa82733f9288d30515a034b854b15ad0a2))
* **go:** Bump go.opentelemetry.io/contrib/instrumentation/net/http/httptrace/otelhttptrace ([#110](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/110)) ([3c58923](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/3c589235ebd967e9480c5faa1f710b11a1a2cd7d))
* **go:** Bump go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp ([#114](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/114)) ([05ee019](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/05ee019dad7620379f68c21113ab8693cdaa2d8d))
* **go:** Bump go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc ([#112](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/112)) ([7c47621](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/7c47621b4aaf959474cdf669b9e934bbc7696cf8))
* **go:** Bump go.opentelemetry.io/otel/sdk from 1.32.0 to 1.33.0 ([#113](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/113)) ([92c6006](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/92c6006b33372594fa54373fec4e9a2a44cd9773))

## [0.1.3](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.1.2...v0.1.3) (2024-11-12)


### Dependencies

* **go:** Bump go.opentelemetry.io/contrib/instrumentation/net/http/httptrace/otelhttptrace ([#99](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/99)) ([0db0012](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/0db0012c37fdcdf1cd3340e82e3502500f23d7ef))
* **go:** Bump go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc ([#101](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/101)) ([927f6dc](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/927f6dcf7bd9f678db7650b1e10dfdba6c59d850))

## [0.1.2](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.1.1...v0.1.2) (2024-10-25)


### Dependencies

* **docker:** Bump golang from 1.22-alpine to 1.23-alpine ([#68](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/68)) ([7adaf52](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/7adaf529b2a76e60fa9889e081518cc669c0df1a))
* **go:** Bump github.com/prometheus/client_golang from 1.19.1 to 1.20.2 ([#72](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/72)) ([ddb1898](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/ddb18988bd2b3c5299c4a19506d2504748d9c427))
* **go:** Bump github.com/prometheus/client_golang from 1.20.2 to 1.20.3 ([#81](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/81)) ([ab9f112](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/ab9f112eb638229076887ad655069321e37aae49))
* **go:** Bump github.com/prometheus/client_golang from 1.20.3 to 1.20.4 ([#89](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/89)) ([e994d4f](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/e994d4fc2f0d387b636e0bf79949927f15a09d61))
* **go:** Bump github.com/prometheus/client_golang from 1.20.4 to 1.20.5 ([#97](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/97)) ([0e2f08f](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/0e2f08f9427c9982457f6cc21bdaf96295bc5f4c))
* **go:** Bump github.com/prometheus/common from 0.54.0 to 0.55.0 ([#59](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/59)) ([7ecc5c7](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/7ecc5c7e88523ca02570a6da76627c5eebd04d1a))
* **go:** Bump github.com/prometheus/common from 0.55.0 to 0.57.0 ([#79](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/79)) ([321ebe5](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/321ebe591be75e648d38947e40f8f2f46e4b6c69))
* **go:** Bump github.com/prometheus/common from 0.57.0 to 0.59.1 ([#82](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/82)) ([045dda8](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/045dda8bb9d44084b557b73fd60f383616cd9850))
* **go:** Bump github.com/prometheus/common from 0.59.1 to 0.60.0 ([#90](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/90)) ([009618a](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/009618a050db9e1eed8792980c44bd2122e347af))
* **go:** Bump github.com/prometheus/common from 0.60.0 to 0.60.1 ([#98](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/98)) ([304fbc5](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/304fbc5bea0902453aeafdaa64d65fe7a531f1c0))
* **go:** Bump go.opentelemetry.io/contrib/instrumentation/net/http/httptrace/otelhttptrace ([#65](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/65)) ([e3c46d7](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/e3c46d7c7a754f5c0a207fc297fcc7ae295a193f))
* **go:** Bump go.opentelemetry.io/contrib/instrumentation/net/http/httptrace/otelhttptrace ([#73](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/73)) ([4dd47af](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/4dd47afdf963f3714c0138bfb39352f5788d6b09))
* **go:** Bump go.opentelemetry.io/contrib/instrumentation/net/http/httptrace/otelhttptrace ([#88](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/88)) ([3b0c7ed](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/3b0c7edb9e8c8aa34b5fe2970226fe8bc9998d79))
* **go:** Bump go.opentelemetry.io/contrib/instrumentation/net/http/httptrace/otelhttptrace ([#95](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/95)) ([9636499](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/9636499e734efcdc949f05547fda1ab7d04cb1e9))
* **go:** Bump go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp ([#76](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/76)) ([3a1e6f3](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/3a1e6f3b3cb777769ff40c5603dce865790ae417))
* **go:** Bump go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp ([#87](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/87)) ([fd01a64](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/fd01a64451081b5485360c67554184a3a96b1534))
* **go:** Bump go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp ([#96](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/96)) ([29c5e7a](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/29c5e7aa7d831921bb3a70ae9e513db1899bd7d0))
* **go:** Bump go.opentelemetry.io/otel from 1.28.0 to 1.29.0 ([#75](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/75)) ([f99e790](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/f99e7908ba969df060166df0abdbf4f9013d5b44))
* **go:** Bump go.opentelemetry.io/otel from 1.29.0 to 1.30.0 ([#85](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/85)) ([34cf881](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/34cf881ffe7d82a57eac0ec949dc9050a8c06e69))
* **go:** Bump go.opentelemetry.io/otel from 1.30.0 to 1.31.0 ([#93](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/93)) ([1798958](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/1798958eeda0a6d919984076e6ee205d0709cd26))
* **go:** Bump go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc ([#62](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/62)) ([2f9b891](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/2f9b89100771f76e7c70d56da242e9860360ed0a))
* **go:** Bump go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc ([#71](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/71)) ([3604883](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/36048833cc10f8c4f90c422886b2f0765c9a4390))
* **go:** Bump go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc ([#83](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/83)) ([c901062](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/c901062b47c34c3a4fee173eb5c0745ded1377fa))
* **go:** Bump go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc ([#94](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/94)) ([f201625](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/f2016259c3116e7154545cbf68293a0f420ccdac))
* **go:** Bump go.opentelemetry.io/otel/sdk from 1.29.0 to 1.30.0 ([#86](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/86)) ([7f6d389](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/7f6d389be36705e0219010c1b8357bd3d02e62c2))
* **go:** Bump go.opentelemetry.io/otel/sdk from 1.30.0 to 1.31.0 ([#91](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/91)) ([e647a21](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/e647a2141fa262c6dc985c5c2cd3b72ed3d9e199))
* **go:** Bump go.opentelemetry.io/otel/trace from 1.29.0 to 1.30.0 ([#84](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/84)) ([5d8b5e7](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/5d8b5e7062e53722ac05126758ed2ec9f162c779))
* **go:** Bump google.golang.org/grpc from 1.64.0 to 1.64.1 ([#67](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/67)) ([31222a6](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/31222a6b60ff5e6d10b6bef623964765f40cd788))

## [0.1.1](https://github.com/hairyhenderson/sagemcom_fast_exporter/compare/v0.1.0...v0.1.1) (2024-06-08)


### Dependencies

* **docker:** bump alpine from 3.19 to 3.20 ([#53](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/53)) ([497348c](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/497348c116b87c3030260b66314fbf19939c2565))
* **go:** Bump github.com/prometheus/common from 0.53.0 to 0.54.0 ([#57](https://github.com/hairyhenderson/sagemcom_fast_exporter/issues/57)) ([799d0bc](https://github.com/hairyhenderson/sagemcom_fast_exporter/commit/799d0bca1a5b6c00a9069330078c48973e672ebd))
