# Yutani Bounce

Yutani Bounce is a planned store-and-forward mode for Yutani. It lets trusted devices hold encrypted files and pass them to another Yutani device when the two devices can reach each other.

It is a file-delivery mesh at the application layer. It is not a Wi-Fi extender, access point, router, or Layer 2 mesh.

## What it would do

Each participating computer runs a small Yutani background service while connected to its normal network. When two trusted devices discover each other, they can exchange queued file bundles. A relay writes the bundle to disk, verifies its integrity, records that it has accepted custody, and keeps it until it can forward it or its expiry policy says it should be removed.

For example:

1. A sender drops a file for a recipient who is currently offline.
2. A nearby office laptop that has opted into Bounce receives and stores the bundle.
3. Later, that laptop encounters another trusted Yutani node that has a route toward the recipient.
4. The bundle moves to that node, or directly to the recipient when it becomes reachable.
5. The recipient verifies the sender, decrypts the file, checks its BLAKE3 digest, and returns a delivery receipt.

The same idea can work across different Wi-Fi networks over time. It only forwards when participating devices have a working network path to each other. It does not create connectivity where none exists.

## End-to-end encryption is a separate requirement

The current direct-transfer mode uses mutually authenticated TLS 1.3 between the two connected devices. That protects a direct sender-to-recipient connection.

Bounce changes the trust boundary. If a file passes through a relay, TLS on each hop alone is not end-to-end encryption. The relay terminates one TLS connection and starts another. It must never receive the file in plaintext.

Before implementing relaying, Yutani needs a file-level encrypted bundle addressed to the final recipient:

- The sender encrypts the content once for the recipient. Relays store and forward only ciphertext.
- The bundle manifest identifies the sender, intended recipient, content hash, expiry, and hop limit.
- The sender signs the manifest with its authenticated device signing key.
- The recipient verifies the signature, decrypts the content, and checks the plaintext BLAKE3 digest.
- Relays can verify ciphertext hashes and custody metadata without learning the file contents.

The existing Ed25519 identity key is for authentication and signatures. It should not be reused as an encryption key. The bundle format should use a separately generated encryption key and a standard construction such as HPKE, with that public key authenticated by the device identity. No custom cryptography.

## What it would not do

- It would not extend Wi-Fi range or increase signal strength.
- It would not transparently route ordinary IP traffic between networks.
- It would not make an offline or sleeping laptop available.
- It would not guarantee delivery if every possible relay is offline, full, or out of range.
- It would not turn every computer on an office network into a relay automatically.

Corporate Wi-Fi can also prevent devices from talking directly to each other through client isolation, firewall rules, or blocked multicast discovery. Bounce would need a clear network status, an alternative pairing method, and IT approval where required.

## Relay controls

Bounce must be opt-in on each device. The owner should choose which people or groups may use its storage and network connection.

The first implementation should include:

- A configurable storage quota and maximum bundle size.
- Expiry times and a maximum hop count.
- Duplicate detection by bundle ID and content hash.
- Durable writes before a custody receipt is issued.
- Retry and resume after disconnects.
- A visible queue showing what is stored, who it is for, and when it expires.
- A way to revoke a relay device and delete its stored bundles.
- No public or anonymous relay mode.

A relay should keep ciphertext only. If it loses power after issuing a custody receipt, the bundle must still be present after restart.

## Practical rollout

1. Finish and test direct transfers on Windows, macOS, and Linux.
2. Add resumable transfers and a durable local queue, without relaying yet.
3. Design and review the encrypted bundle format, recipient encryption keys, signatures, expiry, and receipts.
4. Build one-hop Bounce: sender to one trusted relay, then relay to recipient.
5. Add multi-hop forwarding, duplicate suppression, route hints, hop limits, and custody receipts.
6. Add a Tauri desktop app with a tray presence and a separate background service. Closing the window should not silently stop a relay that the user enabled.
7. Consider platform-specific Wi-Fi Direct or access-point experiments only as a separate project. They are not required for file forwarding over an existing LAN.

## The office-laptop scenario

Yes, the office scenario is realistic as store-and-forward file delivery if the laptops stay awake, remain connected, have enough disk space, and can reach one another through the office network. A laptop can carry encrypted bundles and pass them on when another trusted node appears.

It is not a real mesh Wi-Fi extender. Making a computer act as an access point or router is a separate, OS-specific networking feature with adapter, driver, permission, and network-policy limitations. Bounce should use the existing Wi-Fi instead of trying to replace it.
