# minivtun on macOS

This repository is a macOS-compatible fork of the original `minivtun` project:

- Original upstream: <https://github.com/rssnsj/minivtun.git>

The code in this repo has been adjusted so it can build and run on current macOS versions using the native `utun` interface and Homebrew OpenSSL 3.

## What Changed

- Build support for Homebrew OpenSSL 3 on macOS
- macOS `utun` interface allocation instead of the old `/dev/tunN` path
- macOS IPv4 tunnel address and route setup fixes
- OpenSSL 3 legacy provider loading so older ciphers such as `rc4` still initialize

## Changes From Upstream

This fork currently modifies these areas relative to the original project:

- `src/Makefile`
  macOS build detection for Homebrew OpenSSL 3
- `src/library.c`
  macOS `utun` support, macOS IPv4 interface setup, route setup, and OpenSSL 3 legacy provider loading
- `src/library.h`
  portability fixes for macOS builds
- `src/client.c`
  portability fallback for non-Linux error codes
- `src/server.c`
  portability fallback for non-Linux error codes
- `src/minivtun.c`
  clearer macOS runtime error reporting

## Requirements

- macOS
- Xcode Command Line Tools
- Homebrew
- `openssl@3` installed from Homebrew

Install prerequisites:

```bash
xcode-select --install
brew install openssl@3
```

## Compile

```bash
git clone <your-repo-url> minivtun
cd minivtun/src
make
```

The generated binary will be:

```bash
./minivtun
```

The `Makefile` auto-detects Homebrew OpenSSL on macOS and links against it.

## Basic Checks

Show help:

```bash
./minivtun -h
```

Run as root or with `sudo` when creating the tunnel interface:

```bash
sudo ./minivtun -h
```

## Example Client Command

```bash
sudo ./minivtun -r <server-ip-or-host>:<port> -a <client-tunnel-ip>/<prefix> -e '<shared-key>' -t <cipher>
```

Notes:

- On macOS, `-n` does not force the real interface name. The system will usually create an interface such as `utun6`.
- `sudo` is typically required.
- `TAP` mode (`-E`) is not supported by the macOS `utun` backend in this fork.

## Verify Tunnel State

After the client starts, inspect the interface and routes:

```bash
ifconfig utun6
netstat -rn -f inet | grep 10.10.18
ping 10.10.18.1
```

Replace `utun6` with the actual interface name printed by `minivtun`.

Expected signs of success:

- the `utun` interface exists
- the interface has your tunnel IP, for example `10.10.18.166`
- the VPN subnet route points to the `utun` interface
- the server tunnel IP responds to `ping`

## Install

To copy the binary into `/usr/sbin`:

```bash
cd src
sudo make install
```

## Known Limitations

- Old crypto choices are still supported for compatibility, but they are old.
- OpenSSL 3 may still show deprecation warnings for MD5-based key derivation during build.
- macOS behavior differs from Linux in some routing details because this port uses `utun`.

## Original README

The original upstream README has been preserved as:

- `README.original.md`
