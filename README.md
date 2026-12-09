# Algorand Vanity Address Generator

This command-line interface (CLI) tool is *guaranteed* the fastest tool to get you exactly the Algorand vanity address you want, all while running securely on your local machine.

<p align="center">
  <img src="images/screenshot.png" />
</p>

# Features
- Multi-threading, number of threads customizable by user
- Search for one or more patterns at minimal performance penalty
- Unlimited or once-per-pattern searching
- Load list of pattern strings from json file
- Simple terminal-based user interface
- Automatically saves matching addresses to `vanities.json` file

# Usage

Double-click `release\algo-vanity-gui.exe`, or run `cargo run --release --bin algo-vanity-gui`. The window is where you type the patterns, pick Ed25519 or Falcon, and start the search. `cargo run --release` with no pattern opens the same window. Pass a pattern to use the command line instead.

As the name suggests, a CLI tool is executed from the command-line. On linux it may be necessary to set the binary as executable in its properties. Open a terminal (or command prompt) in the same folder as the binary and type `./algo-vanity-rs -h` on Linux or `algo-vanity-rs -h` on Windows, which will run the binary and show the help prompt. Otherwise the using the tool is as simple as writing which patterns you want to look for, such as `algo-vanity-rs algo rand rocks` which will look for addresses which begin with `ALGO`, `RAND` and `ROCKS`.

```bash
./algo-vanity-rs algo rand rocks
```

To require a prefix and a suffix on the same address, separate them with `...`. This looks for addresses that start with `ALGO` and end with `ROCK`:

```bash
./algo-vanity-rs ALGO...ROCK
```

Three or four characters on each side is the practical range. Four plus four is one search in about a trillion, so it can take days.

Falcon-1024 post-quantum addresses (Algorand scheme `f1`) use the same 58-character format, but each address is a hash of the public key rather than the key itself. Pass `--falcon` to search those. Key generation is much slower than Ed25519 (tens of attempts per second per core, not hundreds of thousands).

```bash
./algo-vanity-rs --falcon algo
```

A Falcon match saves the 25-word mnemonic of the PQ entropy, the canonical salt, and the public key (standard base64). Import that mnemonic as a Falcon key (`algokey pq import`). The same words imported as a normal account are a different Ed25519 address.

Alternatively, it is possible to create a json file, containing a list of strings to use as patterns. This may be more convenient for some uses cases. For example, if a file named `vanity_list.json` exists in the same directory as the binary, and it contains `["algo","rand","rocks"]`, then executing the following command will give the same result as the previous command.

```bash
./algo-vanity-rs vanity_list.json
```

## Build from source

To build from source you will need the [Rust toolchain](https://rustup.rs/). Clone this repository, and run `cargo build --release` to compile an executable binary file. This may take a few minutes. The binary `algo-vanity-rs` will be located in `./target/release/`.

## Download pre-compiled binaries
For safety-reasons, it is recommended to build from source. Windows x64 binaries for this version are in the `release` folder: `algo-vanity-gui.exe` (window) and `algo-vanity-rs.exe` (command line).


By default the tool will run indefinitely until interrupted by the user (Ctrl-C), automatically detect the number of available threads and only look for patterns in the beginning of the address. All of this can be configured, and is explained further in the `-h` prompt.

# How fast?
Thanks to a random number generator (rng) hack, we can get away with generating significantly fewer random seeds. Instead of generating 32 bytes each iteration, we can generate just 32+2 bytes *once* per 10000 iterations, and simply perturb a few of the seed indices. This hack alone doubles the number of addresses/second on my machine, allowing me to reach 215k addresses/second on a 10+ year old i5-3570k. I think that is impressive. The Rust language is also to thank for this speed, and for its easy multi-threading workflow.
