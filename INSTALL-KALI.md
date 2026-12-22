# Installing the OpenCode CLI (OSCP/OSAI build) on Kali Linux

This repo's `build-cli` GitHub Action builds an installable Linux x86_64 binary
from source. Kali is Debian-based (glibc), so the **glibc** build is the right one
(not musl).

## Get the binary

**Option A — from a release (push a `v*` tag):**
```bash
tag=v0.0.1   # whatever tag you pushed
gh release download "$tag" --repo <you>/openoffsec --pattern 'opencode-linux-x64.tar.gz*'
```
Or download `opencode-linux-x64.tar.gz` from the release page.

**Option B — from a main-branch build:** open the latest `build-cli` run under the
repo's Actions tab and download the `opencode-linux-x64` artifact (a zip containing
the tarball).

## Verify and install

```bash
# verify the checksum (optional but recommended)
sha256sum -c opencode-linux-x64.tar.gz.sha256

# extract
mkdir -p ~/.local/opencode
tar -xzf opencode-linux-x64.tar.gz -C ~/.local/opencode

# put it on PATH
ln -sf ~/.local/opencode/bin/opencode ~/.local/bin/opencode
#   (ensure ~/.local/bin is on PATH; or copy to /usr/local/bin with sudo)

opencode --version
```

Launch it in a project directory with `opencode`. The OSCP and OSAI modes appear
alongside Build and Plan; switch to one to load its methodology. The exam-banned-tool
hard block is active in OSCP mode.

## Notes / possible snags

- **glibc, not musl.** The binary links against glibc and is built on Ubuntu 24.04
  (glibc 2.39). Kali Rolling ships a current glibc, so it runs fine. A very old Kali
  install could be too far behind; update it, or build the `linux-x64-musl` target
  instead (change `OPENCODE_TARGET` in `.github/workflows/build-cli.yml`).
- **CPU baseline.** The default build targets x86-64 with AVX2. If you get
  `Illegal instruction` on an older CPU or a minimal VM, rebuild with
  `OPENCODE_TARGET=linux-x64-baseline` for a non-AVX2 binary.
- **Headless build.** The workflow builds with `--skip-web-ui` (CLI/TUI only), so no
  Rust/Rune desktop toolchain is needed. The terminal UI is unaffected.
- **ripgrep is bundled** into the binary by the build, so you don't need `rg`
  installed separately.
