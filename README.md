# ZeroCred: Programmable Anonymous Credentials

This repository contains the prototype implementation of **ZeroCred**, a programmable anonymous credential scheme. It is built in Go using the [gnark](https://github.com/consensys/gnark) zk-SNARK library.

ZeroCred introduces a UTXO-like state transition model for anonymous credentials, enabling both **programmable presentation policies** and **mandatory attribute updates** through zero-knowledge proofs.

## Cryptographic Stack

- **Proving System**: Groth16 over the BLS12-381 curve.
- **Embedded Curve**: Jubjub (twisted Edwards form) for efficient in-circuit elliptic curve operations.
- **Hash Function**: Poseidon2 (sponge mode, domain-separated) for commitments, nullifiers, and Merkle tree nodes.
- **Pseudonyms**: Updatable Public Key (UPK) scheme over Jubjub, generating unlinkable user/verifier pseudonyms ($nym_u$, $nym_v$) that bind keys to per-transition randomness.
- **Signatures**: Schnorr-like signatures over Jubjub for audit authorizations.

## Project Structure

The project is organized into modular packages, separating low-level cryptographic primitives from high-level protocol orchestration:

### 1. Core Protocol & Circuits
- `circuits/`: The core Groth16 R1CS circuits defining the ZeroCred state transitions:
  - `R_Mint`: Initial credential issuance.
  - `R_Show`: Active state transition (presentation) enforcing policy $f_p$.
  - `R_Update`: Passive state transition (mandatory update) enforcing policy $f_a$.
- `state/`: Go structs representing the fixed-layout credential states (`PriState`, `PubState`, `AudState`).
- `protocol/`: Native end-to-end orchestration of the ZeroCred lifecycle (`KeyGen` $\to$ `Mint` $\to$ `Show` $\to$ `Audit` $\to$ `Update`). It also implements the on-chain ledgers (`CDL`, `ADL`, `SNL`, `HDL`).

### 2. Cryptographic Gadgets (Native + In-Circuit)
- `poseidon/`: Domain-separated Poseidon hashing.
- `ec/`: Jubjub curve scalar multiplication.
- `upk/`: Updatable Public Key (UPK) scheme for unlinkable pseudonyms.
- `commit/`: Inner ($cm_s$) and outer ($cm$) credential commitments.
- `nullifier/`: Deterministic nullifiers for double-spend prevention ($sn$, $hd$).
- `merkle/`: Fixed-depth Poseidon Merkle tree for `CDL` and `ADL` accumulators.
- `schnorr/`: Audit authorization signatures.

### 3. Programmable Policies
- `policy/`: Implementations of presentation policies ($f_p$) and update policies ($f_a$).
  - **$f_p$ (Presentation)**: Threshold, Range, Linear, Equality, Polynomial, Set Membership, Lookup.
  - **$f_a$ (Update)**: Add, Affine, Linear Map, Reset, Multiply, Piecewise, HashChain.

### 4. Benchmarking
- `bench/`: Benchmarking harness to measure constraint counts, compile/setup times, proving/verification times, and proof sizes across all relations.

## Getting Started

### Prerequisites
- Go 1.26 or higher.

### Running Tests
To run the comprehensive test suite (which covers native-circuit consistency for all primitives, policy evaluations, circuit constraints, and end-to-end protocol workflows):

```bash
go test ./...
```

### Running Benchmarks
To generate the performance benchmark report (measures constraints, setup time, prove/verify time, and proof sizes):

```bash
go test ./bench/ -v
```

To view the raw wall-clock time of each algorithm and the byte sizes of all variables/states:

```bash
go test ./protocol/ -run TestAlgorithms -v
```

## License

Copyright 2026 The ZeroCred Authors.

Licensed under the Apache License, Version 2.0. See the [LICENSE](./LICENSE) file for the full text.

This software is a research prototype developed to accompany the ZeroCred academic manuscript and is provided on an "AS IS" basis, without warranty of any kind. If you use this work in academic research, please cite the corresponding ZeroCred paper.
