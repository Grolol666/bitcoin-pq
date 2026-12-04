# bitcoin-pq

A study of how to make Bitcoin resistant to quantum computers, working from the Bitcoin Core source code.

This is a personal, independent project. It is not affiliated with Bitcoin Core or with the authors of the BIPs it cites, and nothing here is an official proposal. The code is experimental: do not use it with real funds. If the code proves sound, we will submit it to the community for review.

## The problem

Bitcoin authorizes spends with ECDSA and Schnorr signatures over the secp256k1 curve. A large enough quantum computer running Shor's algorithm could recover a private key from its public key. Any coin whose public key is visible on chain would then be open to theft.

## What this repository contains

| File | Purpose |
|---|---|
| [`finding.md`](finding.md) | The findings and leads, each with a progress colour and, where the code was read, the file and line concerned. Written in French. |
| [`.claude/agents/satoshi.md`](.claude/agents/satoshi.md) | The definition of the Claude Code agent used for the study: its scope and working rules. |

The code does not live here. It is on a fork of Bitcoin Core:

- **Fork**: [Grolol666/bitcoin](https://github.com/Grolol666/bitcoin), branch [`pq`](https://github.com/Grolol666/bitcoin/tree/pq)
- **Build and tests**: the [PQ workflow](https://github.com/Grolol666/bitcoin/actions/workflows/pq.yml), which builds on Linux and runs the unit tests on every push

## The colours in `finding.md`

| Colour | Meaning |
|---|---|
| 🔴 red | Idea or theory. Not yet checked against the code. |
| 🟡 yellow | Impact studied: the relevant code was read and the lines are cited. |
| 🟢 green | Implemented and under test. |
| 🔵 blue | On its way, and beyond (merged, published, proposed). |

An entry only changes colour once the evidence exists.

## Where the study stands

- **Code reading**: the places where Bitcoin Core depends on the elliptic curve are located, along with the extension mechanisms already in place (new witness versions, new tapscript public key types, `OP_SUCCESS` opcodes).
- **Measured obstacles**: the 520-byte limit on script elements blocks every standardized post-quantum signature, and their size would cut block capacity by a factor of roughly 7 to 35, depending on the scheme.
- **First code**: Pay-to-Merkle-Root validation from [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) is written on the `pq` branch, behind a script flag that is not enabled anywhere, with tests taken from the BIP's vectors. The build status is the reference: see the workflow above.
- **Not done yet**: no post-quantum signature is implemented. Relay rules, activation and the wallet are not covered.

Details, figures and sources are in [`finding.md`](finding.md).

## References

- [BIP-360, Pay-to-Merkle-Root](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki)
- [BIP-361, Post Quantum Migration and Legacy Signature Sunset](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki)
- [Bitcoin Core](https://github.com/bitcoin/bitcoin)
