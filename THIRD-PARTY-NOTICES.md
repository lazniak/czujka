# Third-party notices

Czujka 0.0.1a is released under the MIT licence (see `LICENSE`). This file lists what else ships with it or is used by it.

## 1. Bun runtime inside the binary

The single-file binaries of Czujka are built with `bun build --compile`. Each binary contains the Bun runtime (MIT) and the components Bun links or embeds. Bun's own licensing page is the authoritative list:

- https://bun.sh/docs/project/licensing
- https://github.com/oven-sh/bun/blob/main/LICENSE.md
- https://github.com/oven-sh/WebKit (source of the JavaScriptCore/WebKit fork, LGPL)

Summary of that page as read on 2 December 2026. Check the page for the current list.

**Bun itself:** MIT.

**JavaScriptCore and WebKit:** JavaScriptCore and the WebCore files taken from WebKit are under LGPL-2 (GNU Lesser General Public License, as stated by Bun). The source of the fork is published at the WebKit address above.

**Libraries linked into Bun:**

| Component | Licence as stated by Bun |
| --- | --- |
| boringssl | several licenses |
| brotli | MIT |
| libarchive | several licenses |
| llhttp | MIT |
| lol-html | BSD 3-Clause |
| ls-hpack | MIT |
| ls-qpack | MIT (bundled xxhash: BSD 2-Clause) |
| lsquic | MIT (portions from Chromium proto-quic: BSD 3-Clause) |
| mimalloc | MIT |
| picohttpparser | Perl License or MIT License |
| zstd | BSD License or GPLv2 License |
| simdutf | Apache 2.0 |
| tinycc | LGPL v2.1 |
| uSockets | Apache 2.0 |
| zlib-ng | zlib |
| c-ares | MIT |
| libicu 79 | ICU license |
| libbase64 | BSD 2-Clause |
| libuv | MIT |
| libdeflate | MIT |
| libjpeg-turbo | BSD 3-Clause, IJG, zlib |
| libspng | BSD 2-Clause (portions from libpng: PNG Reference Library License v2) |
| stb_image | MIT or public domain |
| libwebp | BSD 3-Clause |
| highway | Apache 2.0 |
| HdrHistogram_c (parts, rewritten in Rust) | CC0 1.0 or BSD 2-Clause |
| sqlite (Linux and Windows) | public domain |
| uWebsockets (fork) | Apache 2.0 |
| Tigerbeetle IO code (parts) | Apache 2.0 |

Bun marks some of these as "not linked" (only headers or derived code are used). They are listed here for completeness.

**Polyfills embedded in Bun (all MIT):** acorn, acorn-walk, assert, browserify-zlib, buffer, constants-browserify, crypto-browserify, domain-browser, events, https-browserify, os-browserify, path-browserify, process, punycode, querystring-es3, stream-browserify, stream-http, string_decoder, timers-browserify, tty-browserify, url, util, vm-browserify.

**Type declarations embedded in Bun:** @types/node (MIT), undici-types (MIT), expect-type (Apache 2.0), types from jest-mock (MIT).

Bun credits two projects without stating a licence on that page: esbuild (the transpiler and module resolver are a port) and Lightning CSS and Servo (the CSS parser is derived from them). See the Bun repository for their terms.

Where a licence requires it, the full text is available at the Bun addresses above. If you need a copy of the corresponding LGPL source of JavaScriptCore, use the WebKit address above.

## 2. Fonts in the panel

The panel (`src/ui/public/fonts`) embeds these fonts, all under the SIL Open Font License 1.1:

- Outfit
- Barlow Condensed
- JetBrains Mono

The licence texts are in `src/ui/public/fonts/licenses/` (`OFL-Outfit.txt`, `OFL-BarlowCondensed.txt`, `OFL-JetBrainsMono.txt`).

## 3. Data

Czujka contains no copy of any vulnerability database. It downloads the data on the user's computer, from OSV.dev, the GitHub Advisory Database (through OSV), CISA KEV, FIRST EPSS, endoflife.date, MITRE CWE and the other sources listed in `docs/ZRODLA-I-LICENCJE.md`. Each source has its own licence. The panel shows them in the "Sources and licences" view ("Źródła i licencje").

## 4. npm runtime dependencies

None. `package.json` declares only development dependencies (`@types/bun`, `typescript`), which are not part of the binary.
