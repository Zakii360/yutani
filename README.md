# yutani

In Japanese, `yutani` stands for "`Hot Spring Valley`"

That's exactly what I see business offices as - Hot Spring Valleys

So what if there was a better solution for file transfer? A cheaper one? One where you don't have to worry about losing your files on a NAS or have them (I have to finish this later this keyboard I'm typing on is ahh)

yutani transfers files directly between devices on the same local network. Each device runs its own yutani process and connects to the receiving device without a cloud account, central server, or file-hosting service.

yutani is under active development. The protocol and command-line interface may change.

## What it does

- Discovers receiving yutani devices on a LAN using mDNS/DNS-SD.
- Transfers files directly between peers over TLS 1.3.
- Provides a local web dashboard and a command-line interface.
- Keeps receiving disabled until the user turns it on.
- Requires a device-pairing confirmation and approval for each incoming file.
- Uses persistent Ed25519 device identities and mutual TLS authentication.
- Uses a three-word session verification phrase derived from the TLS exporter. Compare the phrase on both devices when pairing.
- Pins approved peer certificate fingerprints in `known_peers.json` and blocks a changed key.
- Checks file size and BLAKE3 digest before publishing a received file.
- Streams files in bounded chunks and does not overwrite an existing destination file.

There is no relay, account system, cloud storage, or third-party transfer server in the current direct-transfer mode.

## Current scope

The current implementation is for direct transfers over a local network. It is not a Wi-Fi extender or a general-purpose mesh network. Devices need a working network path to one another.

**yutani Bounce** is a planned store-and-forward mode. It would allow opted-in devices to hold encrypted bundles and forward them when another trusted device becomes reachable. Bounce is not implemented yet. Its relays will need file-level encryption to the final recipient; encrypting each network hop alone is not enough.

See [the Bounce roadmap](docs/yutani-bounce.md).

## Requirements

- Windows, macOS, or Linux.
- Rust 1.89 or newer.
- Devices connected to the same reachable local network.
- mDNS/DNS-SD multicast available on that network.
- The receiving device's yutani transfer port allowed through its firewall. The default is TCP 7701.

Some guest and corporate Wi-Fi networks isolate wireless clients or block multicast. On those networks, discovery or direct transfers may not work even when both devices have internet access.

## Build

Install Rust using [rustup](https://rustup.rs/), then build from the repository root:

```sh
cargo build --release
```

The executable is written to:

- Windows: `target\\release\\yutani.exe`
- macOS/Linux: `target/release/yutani`

You can also run commands through Cargo with `cargo run --`.

## CLI

### Start the dashboard

```sh
yutani serve
```

Open the address printed by yutani, normally:

```text
http://127.0.0.1:7700
```

The dashboard listens on loopback only. It is intended to be opened on the same computer.

Receiving is off by default. Enable it in the dashboard when this device should appear as a receiver.

To start the dashboard with receiving enabled:

```sh
yutani serve --receive
```

To change the dashboard port:

```sh
yutani serve --port 7800
```

### Find receivers

```sh
yutani discover
```

This performs a short passive search. It does not enable receiving or advertise this device.

### Send a file

First enable receiving on the destination device. Then run:

```sh
yutani send ./report.pdf --to "Office laptop"
```

The `--to` value can be a discovered device name, device UUID, or IP address. yutani displays the session verification phrase. Compare it with the phrase shown on the other device before approving the connection and transfer.

### Receive from the terminal

```sh
yutani receive
```

By default, incoming files are saved in `./downloads` and the peer listener uses port `7701`.

Choose a different download directory or port:

```sh
yutani receive --dir ./received --port 7801
```

Keep this command running while the device is accepting transfers. Press Ctrl+C to stop it.

Run `yutani --help` or `yutani <command> --help` for command options.

## Local data

yutani stores its device identity and approved peer fingerprints in a per-user data directory.

Set `YUTANI_HOME` to override the location. Otherwise the defaults are:

| Platform | Default location |
|---|---|
| Windows | `%APPDATA%\\Yutani` |
| macOS | `~/Library/Application Support/Yutani` |
| Linux | `$XDG_CONFIG_HOME/yutani`, or `~/.config/yutani` when `XDG_CONFIG_HOME` is not set |

Important files:

- `identity.json`: the device ID, Ed25519 certificate, and private key.
- `known_peers.json`: fingerprints for peers approved by this device.

The private key in `identity.json` is stored unencrypted. yutani restricts file permissions on Unix and relies on the Windows directory ACL. Keep the data directory private. Do not publish, share, or copy an identity file to another device.

Received files are written to the selected download directory. The dashboard's temporary outgoing uploads are stored under the yutani data directory and removed after the request completes, is rejected, or expires.

## Security model

Direct transfers use TLS 1.3 with mutual certificate authentication. Both devices use persistent Ed25519 identities. The TLS connection trusts the exact peer certificate exchanged during connection setup; it does not disable certificate verification or accept arbitrary certificates.

For pairing, both devices derive the same three-word session phrase from TLS exporter material. The phrase is specific to that TLS session and is intended for users to compare on both screens. On approval, the peer certificate fingerprint is saved locally. A later connection presenting a different certificate for the same device ID is blocked rather than silently trusted.

The receiving device must be explicitly enabled, and the user must approve each incoming file. Received files are written to a temporary file, checked against the advertised size and BLAKE3 digest, and only then published. Existing files are not overwritten.

This is an actively developed project, not a security-audited product. Protect the local identity file, compare pairing phrases carefully, and do not treat a successful build or test suite as a substitute for a security review.

## Development and tests

Check all targets and run the test suite:

```sh
cargo check --all-targets
cargo test --all-targets
```

The GitHub Actions workflow runs these checks on Linux, Windows, and macOS.

The current test suite includes direct TLS file transfer, certificate and peer-pin checks, and loopback mock-device tests. These tests do not replace testing on physical devices and real Wi-Fi networks.

## Project layout

```text
src/
  app.rs          shared application state and transfer lifecycle
  cli.rs          command-line interface
  discovery.rs    mDNS/DNS-SD discovery
  identity.rs     persistent Ed25519 device identity
  peer_store.rs   trusted peer certificate pins
  protocol.rs     wire protocol and application events
  transport.rs    TLS connections and file streaming
  web.rs          local dashboard server
  main.rs         executable entry point
web/
  index.html      bundled local dashboard
tests/
  device_matrix.rs
docs/
  architecture.md
  yutani-bounce.md
```
