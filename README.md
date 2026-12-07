# PurrDroid

Android apps on Linux, in a virtual machine where everything written to disk is encrypted and everything else stays in memory. Made for FerroOS, it runs on any Linux with KVM. Written in Rust.

PurrDroid is new and hasn't had a security audit. Parts of the bridge into Android haven't been tried on a real device yet.

## What it does

- Runs BlissOS (with Google Play or microG) or the Android 15 emulator image in QEMU with KVM
- Encrypts Android's disk sector by sector with a key sealed by your password and keyfiles
- Can hide a second Android behind a decoy password
- Drop files or APKs on the window to send them in; files saved in Android come back out
- Routes every app through Tor if you want, or cuts the network off
- Gives Android a random serial number and network address, and no microphone, camera or location

## Install

You need KVM (`/dev/kvm`) and QEMU. Download the static x86_64 build from [Releases](https://github.com/anti-ghostsec/PurrDroid/releases), then run `./install.sh` and open PurrDroid from the Start menu. It walks you through choosing an Android, setting a password and installing it. Everything can also be done from a terminal: `purrdroid help`.

[docs/DETAILS.md](docs/DETAILS.md) explains the encryption, hidden Androids and the emulator engine, and lists what PurrDroid can't do yet.

## Build

```sh
cargo build --release
cargo test --release
```

The vault uses `vaultkit` from [deniable](https://github.com/anti-ghostsec/deniable).

## License

MIT or Apache-2.0, at your option.
