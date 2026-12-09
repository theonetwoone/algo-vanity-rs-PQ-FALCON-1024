# Algorand Vanity Address Generator

Find an Algorand address that starts with the characters you want, ends with them, or both. It runs on your machine. Ed25519 is the fast default. Falcon-1024 is optional.

The window is the easy start. Pick the key type, type the patterns, choose where they have to match, set the threads, and start or stop the search.

<p align="center">
  <img src="images/GUI.png" alt="Algorand vanity window" />
</p>

# Features

- Window for key type, patterns, placement, threads, and the save path
- Falcon-1024 post-quantum addresses (Algorand scheme `f1`) as well as Ed25519
- Prefix and suffix on the same address (`PREFIX...SUFFIX`)
- One pattern, or several at once
- Run until you stop, or stop after each pattern is found once
- Load patterns from a json file
- Terminal interface when you pass a pattern on the command line
- Saves matches to `vanities.json`

# Usage

Download the Windows build from the [v0.3.0 release](https://github.com/theonetwoone/algo-vanity-rs-PQ-FALCON-1024/releases/tag/v0.3.0) and double-click `algo-vanity-gui.exe`. `algo-vanity-rs.exe` with no arguments opens the same window.

From source:

```bash
cargo run --release --bin algo-vanity-gui
```

`cargo run --release` with no pattern opens the window too.

In the window, one pattern per line, or several separated by spaces. `PREFIX...SUFFIX` always checks both ends, for example `ALGO...ROCK`. Plain patterns use the checkboxes: start, anywhere, or end.

Three or four characters on a side is the practical range. Four plus four is about one address in a trillion, so it can take days.

## Command line

Pass a pattern and the terminal interface is used instead of the window. `algo-vanity-rs -h` lists the flags.

```bash
./algo-vanity-rs algo rand rocks
./algo-vanity-rs ALGO...ROCK
./algo-vanity-rs --falcon algo
./algo-vanity-rs vanity_list.json
```

`vanity_list.json` is a list of strings, such as `["algo","rand","rocks"]`.

<p align="center">
  <img src="images/screenshot.png" alt="Terminal interface" />
</p>

## Falcon-1024

Falcon addresses use the same 58-character format. Each one is a hash of the public key, not the key itself. Key generation is much slower than Ed25519: tens of attempts per second per core, not hundreds of thousands.

A Falcon match saves the 25-word mnemonic of the PQ entropy, the canonical salt, and the public key (standard base64). Import that mnemonic as a Falcon key with `algokey pq import`. The same words imported as a normal account are a different Ed25519 address.

## Build from source

Install [Rust](https://rustup.rs/), clone this repository, and run `cargo build --release`. The binaries are `target/release/algo-vanity-gui` and `target/release/algo-vanity-rs`. Building from source is the safer option. The published Windows executables are on the [release](https://github.com/theonetwoone/algo-vanity-rs-PQ-FALCON-1024/releases/tag/v0.3.0).

By default a search runs until you stop it, uses the available threads, and matches plain patterns at the start of the address.

# How fast?

Ed25519 search reuses one random fill. It generates 32 bytes once per 10,000 addresses and then perturbs two seed bytes, instead of filling 32 new bytes every address. On one machine that about doubled the rate, to 215k addresses per second on an i5-3570k. Falcon-1024 cannot use that shortcut. Each Falcon address is a full key generation.
