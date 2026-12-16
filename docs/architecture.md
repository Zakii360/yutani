# Yutani architecture

## Runtime topology

```mermaid
flowchart LR
    Browser["Local Web UI"]
    WS["Axum HTTP + WebSocket<br/>127.0.0.1:7700"]
    CLI["CLI"]
    Core["Shared Rust core<br/>authoritative state actor"]
    Events["Event broadcast"]
    MDNS["mDNS / DNS-SD<br/>_yutani._tcp.local."]
    Peer["TLS 1.3 peer listener<br/>LAN interface :7701"]
    Remote["Remote Yutani peer"]

    Browser <-->|"same-origin WS"| WS
    WS <-->|"commands / snapshots"| Core
    CLI <-->|"same core API"| Core
    Core --> Events
    Events --> WS
    Core -->|"register only after listener is ready"| MDNS
    MDNS <-->|"LAN discovery"| Remote
    Remote <-->|"direct TLS connection"| Peer
    Peer <-->|"transfer tasks + state events"| Core
```

## Responsibilities

- **Shared Rust core:** owns receive-mode state, pending approvals, active transfers, device identity, and lifecycle transitions.
- **Axum:** serves the bundled UI on loopback and bridges WebSocket commands/events. It does not perform LAN discovery or transfer file data.
- **mDNS/DNS-SD:** advertises receiving devices through `_yutani._tcp.local.`. TXT records contain only protocol/device metadata and a certificate fingerprint, never filenames or transfer contents.
- **TLS peer listener:** accepts direct peer connections on a separate transfer port. The UI port and transfer port are deliberately separate because ordinary HTTP/WebSocket traffic and the peer TLS protocol must not compete for the same TCP listener.
- **CLI:** invokes the same core operations as the Web UI. It does not implement a second transfer engine.

The `serve --port 7700` option configures the loopback web dashboard. The peer listener uses its own transfer port (7701 by default); DNS-SD publishes the actual transfer port.

## Receive-mode state machine

Only the core state actor may change receive mode. Web UI and CLI requests enter the same command queue. The actor serializes lifecycle changes and never holds a state lock across network I/O.

### Enable

1. Move from `disabled` to `starting`; duplicate enable requests are idempotent.
2. Bind the peer TLS listener and determine its actual port.
3. Start the accept loop and mark the listener ready.
4. Register `_yutani._tcp.local.` with the listener's actual port and device metadata.
5. Publish `ReceiveModeChanged { enabled: true }`.

The mDNS service is not visible before the listener is accepting connections. This prevents discovery from showing a receiver that cannot yet accept a transfer.

### Disable

1. Mark receive mode as `stopping` immediately so new offers are rejected.
2. Deregister the mDNS service and wait for deregistration to complete.
3. Stop accepting new peer connections.
4. Let already-approved transfers finish; pending offers are rejected.
5. Publish `ReceiveModeChanged { enabled: false }`.

Disabling receive mode does not silently cancel files that the recipient already approved. Shutting down the whole process is a separate cancellation path.

## Message and transfer lifecycle

1. Peers establish TLS 1.3, then exchange `Handshake` control messages in both directions.
2. Each side verifies that the handshake device identity matches the certificate identity.
3. The TLS exporter produces a per-session short authentication string (SAS). Both users compare the same six-digit code or four-word phrase. A transfer must not begin until the receiving user approves the request and the first-contact SAS check succeeds.
4. The sender sends `TransferOffer` with a safe display filename, exact byte length, expected BLAKE3 digest, and chunk-size limit.
5. The receiver presents the offer and SAS. `TransferAccept` is sent only after explicit user approval; otherwise the receiver sends `TransferReject`.
6. The sender streams ordered `FileChunk` frames. The receiver writes to a temporary file, enforces the declared length and sequence, and updates a BLAKE3 hasher incrementally.
7. Once exactly the declared number of bytes has arrived, the receiver verifies the digest, atomically moves the temporary file into the chosen destination, and sends `TransferComplete`.

A disconnect before verification is a failed transfer, never a completed file. The receiver never uses the sender-provided filename as an unchecked filesystem path.

## Frame format and memory bounds

The outer frame uses `tokio_util::codec::LengthDelimitedCodec`: a four-byte unsigned big-endian body length followed by the frame body. The codec is configured with `MAX_WIRE_FRAME_SIZE`.

The first body byte identifies the frame:

- `0x01`: JSON control message, limited to 64 KiB.
- `0x02`: binary file chunk.

A file-chunk body contains the kind byte, 16-byte transfer UUID, 8-byte big-endian sequence number, 4-byte big-endian payload length, and at most 1 MiB of file data. The receiver validates the payload length against both the frame length and negotiated chunk limit.

This keeps file contents out of JSON and bounds per-frame memory. Large files are streamed rather than loaded into memory.

## Discovery distinction

Advertising and browsing are different operations. **Advertising is always gated by explicit receive-mode opt-in.** The standalone `yutani discover` command performs a temporary passive browse so users can find other receivers even when their own device is not accepting files. It does not publish this device or make it reachable as a receiver.

## Trust model

- The device's Ed25519 private key and self-signed certificate are generated once and stored locally with restrictive permissions.
- The certificate fingerprint advertised through mDNS is a discovery hint, not an authenticated identity by itself.
- First-contact pairing is confirmed using a short authentication string derived from TLS 1.3 exporter material. Both endpoints display the same value for manual comparison before a transfer is approved.
- After a successful first-contact comparison, the peer certificate fingerprint is pinned locally for subsequent connections.
- A mismatch aborts the connection. There is no global invalid-certificate bypass and no third-party CA, relay, or key server.

The certificate verification and first-contact pinning implementation must use Rustls APIs and must be reviewed carefully in the identity and transport phases. No custom cipher, key exchange, signature scheme, or cryptographic primitive is introduced.


## Identity storage

The identity lives in `identity.json` inside a dedicated Yutani data directory. It contains a stable UUID, the device display name, the self-signed Ed25519 certificate, and its PKCS#8 private key.

The private key is stored unencrypted on disk. On Unix, the directory is set to mode `0700` and the file to `0600`. On Windows, the file inherits the directory's access-control list, so the application data directory must remain user-private. Do not sync or share this file.

The advertised fingerprint is a BLAKE3 digest of the DER certificate and is labelled `blake3:`. It is a discovery hint only. A peer must still authenticate the TLS certificate and perform first-contact comparison before trusting the device.


## Direct transport

A peer connection begins with a small bounded preface exchange that carries each device's existing self-signed certificate. This is not treated as authentication. Each side then configures Rustls to trust only the exact certificate received from the other side and establishes mutual TLS with TLS 1.3 only. The authenticated certificate received inside TLS must byte-match the preface certificate.

If a peer fingerprint is known from discovery or a previous trust decision, it is checked before the TLS handshake. Each side derives the same six-digit comparison code from the TLS exporter. The transport does not allow sending or accepting a file until the local caller explicitly confirms that the code matches on both devices. There is no accept-all certificate verifier.

The transport accepts an optional expected fingerprint, but Phase 3 does not yet include the persistent peer-pin database or a pairing screen. Those belong in the shared application state and user interface in Phase 4.

After TLS is established, the peers exchange protocol version, device ID, display name and certificate fingerprint. The fingerprint must match the certificate authenticated by TLS. The comparison code is session-specific; it is not a replacement for saving a peer fingerprint after the user confirms the connection.

## File transfer implementation

The sender hashes the file before creating the offer, then hashes it again while streaming. If the source changes between those passes, the sender cancels the transfer. The receiver accepts only the expected transfer ID and contiguous chunk sequence, enforces the negotiated chunk size and declared file size, and hashes data as it writes.

Incoming data is written to a uniquely named temporary file in the user's selected destination directory. The receiver sanitizes the display filename, verifies the BLAKE3 digest, syncs the file, and publishes it without overwriting an existing file. Name collisions use a numbered suffix. A completion acknowledgement is sent only after verification and publication.

The transport API exposes the offer, approval/rejection, progress, send, and receive operations. The CLI and Web UI will call these same methods in Phase 4.


## Running Yutani

The CLI has four commands:

- `yutani serve` starts the dashboard on `127.0.0.1:7700`.
- `yutani serve --receive` starts the dashboard and enables receiving.
- `yutani discover` passively lists nearby Yutani receivers.
- `yutani send <FILE_PATH> --to <DEVICE_NAME_OR_IP>` starts a direct transfer.
- `yutani receive --dir ./downloads` receives files from the terminal without starting the dashboard.

The dashboard is served from the binary and is bound to loopback only. Browsers on other devices cannot connect to the dashboard listener. Its upload route accepts a file from the local browser, stores it in a temporary local directory, and sends it directly to the selected peer over the TLS transport. Temporary uploads are removed after completion, rejection, or request expiry.

The WebSocket and upload endpoints check the browser `Origin` against the exact loopback origin used to open the dashboard. This prevents unrelated websites from issuing local dashboard commands from a visitor's browser.

## Pairing and approvals

An incoming connection first creates a pairing request. Both devices display the session verification code before the sender sends a file offer. The receiving user can block the connection at this step. After the connection is verified, each file still needs its own approval. Accepting a device connection does not automatically accept later file transfers.


## Persistent peer trust

The local data directory contains `known_peers.json`. It records a device ID, display name, certificate fingerprint, and first/last-seen timestamps after the user confirms the session verification code. On Unix, the file is created with mode 0600 and the containing directory is set to 0700.

Before an outgoing connection, Yutani checks the discovered device ID and certificate fingerprint against this store. Incoming TLS connections are checked against the same store after the authenticated device handshake. A pinned device ID presenting a different certificate fingerprint is blocked and reported; Yutani does not replace the saved pin automatically. Removing a pin requires the user to edit or remove the local trust entry.

The session comparison code is a four-digit Short Authentication String derived from the TLS 1.3 exporter. It is session-specific and displayed on both devices for first-contact confirmation. Incoming handshakes are rate-limited to five attempts per source IP in a ten-minute window to make repeated short-code guessing impractical. The saved certificate pin is what preserves trust across later sessions; the code alone is not a persistent identity.
