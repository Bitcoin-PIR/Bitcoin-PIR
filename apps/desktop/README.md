# BitcoinPIR Node (desktop)

A Tauri window around `unified_server`: it edits `node.toml` and runs one
server process per `[[service]]`. The server is bundled as a sidecar that
`scripts/prepare-sidecar.mjs` builds from this checkout.

## Build

Everywhere: rustup (the toolchain comes from `rust-toolchain.toml`), Node 22,
CMake, and a C++20 compiler for the OnionPIR engine inside the sidecar.

| Platform | Also needs |
| --- | --- |
| macOS | Xcode command line tools |
| Linux | `libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev pkg-config`; `rpm` for the RPM bundle |
| Windows x86_64 | the MSVC build tools, for the window; MinGW-w64 GCC (posix threads) with `make` or `mingw32-make` on `PATH`, and `rustup target add x86_64-pc-windows-gnu`, for the sidecar |

```sh
cd apps/desktop
npm ci
npm run dev                  # the app against a Vite dev server
npm run desktop:build        # release bundles for this platform, under target/release/bundle
npm run desktop:build-debug
```

Windows builds the sidecar for `x86_64-pc-windows-gnu`: the OnionPIR engine
uses `unsigned __int128`, which the Microsoft compiler does not have. The
window itself is an ordinary MSVC build. The sidecar links the C++ runtime
statically and needs no DLL beyond Windows' own.

`BPIR_UNIFIED_SERVER`, or a service's `server_binary` in `node.toml`, runs
another `unified_server` instead of the sidecar.
