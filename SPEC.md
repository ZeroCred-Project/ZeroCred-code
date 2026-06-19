# ZeroCred 鈥?Protocol & Security Specification

> Single source of truth for the **generic construction**, its constraints, and
> the security model/proof roadmap. The security model and proofs target the
> **generic construction** (primitive abstractions), not a specific
> instantiation. Section numbers are referenced from the Go sources
> (e.g. `nullifier.go` cites `SPEC 搂3`, `schnorr.go` cites `SPEC 搂5, 搂9`,
> `show.go` cites `SPEC 搂7.2`, `update.go` cites `SPEC 搂7.3`).

---

## 搂1 Overview

ZeroCred is a programmable, fully decentralized anonymous credential scheme. A
credential is a nested state commitment recorded on a public ledger; both
**presentation** (`Show`) and **mandatory update** (`Update`) are modeled as
zero-knowledge state transitions in the Zerocash UTXO/nullifier style, augmented
with a zk-promises-style audit/callback mechanism.

Lifecycle (state-machine invariant):

```
Mint 鈹€鈹€鈻?[settled state: nym_v = NULL]
            鈹? Show   (consumes a settled state, emits a pending-audit state)
            鈻?
        [pending-audit state: nym_v 鈮?NULL]
            鈹? Audit  (verifier signs f_a over nym_v')   鈥?off-circuit
            鈹? Update (consumes pending-audit state, applies f_a, emits settled)
            鈻?
        [settled state: nym_v = NULL] 鈹€鈹€鈻?Show 鈹€鈹€鈻?...
```

**Key invariant (enforced by relations, see 搂7):** a *pending-audit* state
(`nym_v 鈮?NULL`) can be consumed **only** by `Update`, and `Update` requires a
valid verifier audit signature `未'`. Therefore a user cannot present again
without first ingesting the audit 鈥?this is what makes updates *mandatory*.

---

## 搂2 Building blocks & assumptions

| Abstraction | Required security | Concrete instantiation |
|---|---|---|
| `COM` (commitment) | computationally hiding + binding | Poseidon2-based commitment over BLS12-381 `F_r` |
| `NYM` (pseudonym) | unforgeability + unlinkability (DDH) | UPK / updatable public keys (Quisquis) over Jubjub |
| `PRF` | pseudorandomness; deterministic (random-oracle model for the nullifier derivations `sn,hd`, whose seeds appear on chain only as one-way images 鈥?see 搂3) | Poseidon2 with domain tags |
| `Sig` (audit auth.) | EUF-CMA | Schnorr over Jubjub (base point `nym_{v,1}'`), challenge Poseidon2 |
| `ZKP` (zk-SNARK) | knowledge-soundness + **simulation-extractability** + zero-knowledge | Groth16 (gnark), CRS via MPC ceremony / updatable SRS |
| accumulator (ledger membership) | soundness | Merkle tree (Poseidon2), root published on chain |

The proof relies on all of the above. **Simulation-extractability** is essential:
proofs are posted on a public ledger, so the simulator must (a) simulate honest
proofs without witnesses and (b) extract witnesses from adversarial proofs even
after seeing simulated ones (non-malleability).

---

## 搂3 Nullifiers and handles

Deterministic, domain-separated PRF outputs. `upk = (upk_1, upk_2)` and
`vpk = (vpk_1, vpk_2)` are each two Jubjub points (4 field coordinates).

```
sn      = PRF(DS_SN,  upk_1, upk_2, s_u)     // serial number  (spend nullifier)
hd      = PRF(DS_HD,  vpk_1, vpk_2, s_v)     // audit handle    (audit nullifier)
未_leaf  = PRF(DS_ADL, R_a, z_a)              // ADL leaf (commitment to an audit signature)
```

Design rationale:
- `sn` binds `upk` **and** the per-state secret `s_u`, so a credential cannot be
  re-spent under a re-randomized secret.
- `hd` is keyed by the **user-private** secret `s_v` (with `vpk` as a public
  domain input). A verifier knowing `vsk` therefore **cannot** recompute `hd`
  from `nym_v' = NYM(vpk, s_v)`; this is what gives Show鈫扷pdate unlinkability
  against an honest-but-curious verifier (see 搂10, Anonymity).

> **PRF keying requirement (anonymity-critical):** the PRF that produces `hd`
> MUST be keyed by `s_v` with `vpk` as a public input 鈥?never keyed by any
> `vsk`-derived value.

> **Random-oracle modeling (proof-critical):** the seed `s_u` (resp. `s_v`)
> never appears on chain in the clear 鈥?only as the one-way image `nym_u`
> (resp. `nym_v`). Standard PRF security assumes a fully hidden key, so the proof
> models the nullifier hash as a random oracle: an adversary can evaluate it at
> an honest user's seed only by querying that secret, which it cannot produce
> except with negligible probability. This justifies replacing `sn,hd` with
> random values in the simulation (搂11).

---

## 搂4 State structures

```
Inner commitment:  cm_s = COM(nym_u, a_s, k)            nym_u = NYM(upk, s_u)
Outer commitment:  cm   = COM(cm_s, a_p, nym_v, r)
```

- **Private state** `pristate` = (usk, upk, a_s, k, s_u, ...).
- **Public state** `pubstate` = (nym_u, sn, cm_s, a_p, cm, r, nym_v, f, ...),
  posted on chain; carries the proof 蟺 and the relevant policy block.
- **Audit state** `audstate` = (nym_v', f_a, 未'), posted on chain.

`NULL` is the canonical empty value. A *settled* state has `nym_v = NULL`
(emitted by `Mint`/`Update`); a *pending-audit* state has `nym_v 鈮?NULL`
(emitted by `Show`).

---

## 搂5 Field / scalar conventions

- All hashing uses Poseidon2 with a unique domain tag `DS_*` prepended to the
  input vector (sponge mode). Native and in-circuit implementations MUST share
  the same parameter set, tag assignments, and absorption order so that a value
  committed natively and recomputed in-circuit are field-element-identical.
- The Schnorr challenge `c_a` is an `F_r` digest reduced to a Jubjub scalar by
  taking its low `ScalarBits = 252` bits; native and circuit MUST use the
  identical reduction.

---

## 搂6 Algorithms (execution steps)

Ledger lists: `CDL` (credential states), `ADL` (audit states), `SNL` (serial
numbers), `HDL` (audit handles). Membership checks below are accumulator
(Merkle-root) checks in the concrete construction.

1. **Setup(1^位) 鈫?pp.** Generate primitive parameters; run `ZKP.Setup` via an
   **MPC ceremony / updatable SRS** (no single party learns the trapdoor).
   Initialize `(CDL, ADL, SNL, HDL) := (鈭?鈭?鈭?鈭?`.
2. **VKeyGen(pp) 鈫?(vsk, vpk).** Verifier key pair via `NYM.KeyGen`.
3. **Mint(a_s) 鈫?(pristate, pubstate).** Sample `(k, s_u, r)`; compute
   `nym_u, cm_s`; set irrelevant fields to `NULL`; prove `R_Mint` (搂7.1).
4. **MintVfy(pubstate, a_p) 鈫?0/1.** Verify 蟺; compute
   `cm = COM(cm_s, a_p, NULL, r)`; append `cm` to `CDL`.
5. **Show(pristate, pubstate, f_p, vpk) 鈫?(pristate', pubstate').** Sample
   `(k', s_u', s_v', r')`; compute fresh `nym_u', cm_s'`, `sn' = PRF(upk, s_u)`,
   `nym_v' = NYM(vpk, s_v')`, `cm' = COM(cm_s', a_p, nym_v', r')`; prove
   `R_Show` (搂7.2).
6. **ShowVfy(pubstate', f_p) 鈫?0/1.** Verify 蟺'; require `sn' 鈭?SNL`; append
   `sn' 鈫?SNL`, `cm' 鈫?CDL`.
7. **Audit(pubstate', vsk, f_a) 鈫?audstate.** Read `nym_v'`; fix
   `f_a := (id_{f_a}, 胃_a)`; `未' = Sig.Sign(vsk, nym_v', f_a)`; output
   `(nym_v', f_a, 未')`.
8. **AudVfy(audstate) 鈫?0/1.** Verify `Sig.Vfy(未', nym_v', f_a)`; append
   `未' 鈫?ADL`.
9. **Update(pristate', pubstate', audstate, vpk) 鈫?(pristate'', pubstate'').**
   Sample `(k'', s_u'', s_v'', r'')`; compute
   `(a_s'', a_p'') = f_a(a_s', a_p')`, fresh `nym_u'', cm_s''`,
   `sn'' = PRF(upk, s_u')`, `hd'' = PRF(vpk, s_v')`,
   `cm'' = COM(cm_s'', a_p'', NULL, r'')`; prove `R_Update` (搂7.3).
10. **UpdVfy(pubstate'') 鈫?0/1.** Verify 蟺''; require `sn'' 鈭?SNL` and
    `hd'' 鈭?HDL`; append `sn'' 鈫?SNL`, `hd'' 鈫?HDL`, `cm'' 鈫?CDL`.

---

## 搂7 Relations (all constraints enumerated)

Notation: a relation holds iff **every** conjunct below is satisfied.

### 搂7.1 R_Mint
Statement `stm = (nym_u, cm_s)`; witness `wit = (usk, upk, a_s, k, s_u)`.

1. `(usk, upk)` is a valid key pair.
2. `nym_u = NYM(upk, s_u)`.
3. `cm_s = COM(nym_u, a_s, k)`.

### 搂7.2 R_Show
Statement `stm = pubstate'`; witness `wit = (pristate, pubstate, pristate')`.

Ownership of old (consumed) state:
1. `(usk, upk)` is a valid key pair.
2. `nym_u = NYM(upk, s_u)`.
3. `cm_s = COM(nym_u, a_s, k)`.
4. `cm  = COM(cm_s, a_p, nym_v, r)`.
5. `cm 鈭?CDL`.
6. **`nym_v = NULL`**  鈫?*consumed state must be settled (not pending-audit).*
   **This is the constraint that makes updates mandatory** (see 搂1 invariant).

Spend nullifier:
7. `sn' = PRF(upk, s_u)`.

Correct formation of the new (pending-audit) state:
8. `nym_u' = NYM(upk, s_u')`.
9. `cm_s' = COM(nym_u', a_s, k')`.
10. `nym_v' = NYM(vpk, s_v')`  *(in the concrete construction this is deferred:
    `nym_v'` enters as an unverified public input hashed into `cm'`; its validity
    is enforced by R_Update 搂7.3 c4 鈥?see 搂12).* 
11. `cm' = COM(cm_s', a_p, nym_v', r')`.

Policy:
12. `f_p(a_s, a_p) = 1`.

### 搂7.3 R_Update
Statement `stm = pubstate''`; witness `wit = (pristate', pubstate', pristate'', audstate)`.

Ownership of shown (consumed, pending-audit) state:
1. `(usk, upk)` is a valid key pair.
2. `nym_u' = NYM(upk, s_u')`.
3. `cm_s' = COM(nym_u', a_s', k')`.
4. `nym_v' = NYM(vpk, s_v')`  鈫?*verified here (unlike Show).*
5. `cm' = COM(cm_s', a_p', nym_v', r')`.
6. `cm' 鈭?CDL`.

Audit authorization (full binding of `f_a`):
7. `未' 鈭?ADL`.
8. `Sig.Vfy(未', nym_v', f_a) = 1`, where the signed message binds
   `(nym_v', id_{f_a}, 胃_a)` 鈥?i.e. **both** the update-function identity and its
   public parameters.
9. `(a_s'', a_p'') = f_a(a_s', a_p')` using the **same** `f_a` that was signed in
   c8. (Prevents substituting a milder policy than the verifier authorized.)

Nullifiers:
10. `sn'' = PRF(upk, s_u')`.
11. `hd'' = PRF(vpk, s_v')`.

Correct formation of the new (settled) state:
12. `nym_u'' = NYM(upk, s_u'')`.
13. `cm_s'' = COM(nym_u'', a_s'', k'')`.
14. `cm'' = COM(cm_s'', a_p'', NULL, r'')`.

---

## 搂8 Ledger semantics

- `CDL` is append-only; never removes leaves. A state is "spent" when its `sn`
  (and, for pending-audit states, `hd`) appears in `SNL`/`HDL`.
- `SNL` prevents double-presentation / double-update (a state's `sn` is unique
  because `sn = PRF(upk, s_u)` and each transition samples fresh `s_u`).
- `HDL` prevents reusing one audit authorization for two updates.
- A pending-audit leaf (`nym_v 鈮?NULL`) is unspendable by `Show` (c6 of 搂7.2);
  the only way to consume it is `Update`, which requires `未' 鈭?ADL` and a valid
  signature 鈥?enforcing the mandatory-update invariant.

---

## 搂9 Audit signature

Schnorr-style signature whose base point is `nym_{v,1}'` (not the group
generator). With `nym_v' = (s_v'路vpk_1, s_v'路vpk_2)` and `vpk_2 = vsk路vpk_1`, we
have `nym_{v,2}' = vsk路nym_{v,1}'`. Signer (verifier) knows `vsk`:

```
R_a = r_a 路 nym_{v,1}'
c_a = PRF(DS_CA, R_a, nym_{v,1}', nym_{v,2}', 胃_a)   // reduced to a Jubjub scalar
z_a = r_a + c_a 路 vsk   (mod 鈩?
```

Verification (native and in-circuit):
```
z_a 路 nym_{v,1}'  ==  R_a + c_a 路 nym_{v,2}'
```

> **Generic vs. concrete binding.** In the **generic** construction the signed
> message is the full `f_a = (id_{f_a}, 胃_a)`, so the authorization binds the
> complete update semantics. In the **concrete** challenge above, `c_a` absorbs
> `胃_a` but the function identity `id_{f_a}` is currently fixed only by the
> compile-time circuit module 鈥?see 搂12 alignment item.

---

## 搂10 Security model (DAC-style ideal functionality)

> **Layering rule.** This section is stated **only** in terms of the formal
> syntax of 搂6 鈥?the ten algorithms and their abstract inputs/outputs
> (`pp, vsk/vpk, pristate, pubstate, audstate, a_s, a_p, f_p, f_a`). It is
> deliberately **construction-agnostic**: no internal variable
> (`nym_*, cm_*, sn, hd, s_*, k, r, 未`) appears here. How the generic
> construction realizes these abstractions is argued only in 搂11.

We follow the DAC / zk-promises real-vs-ideal paradigm with static corruption
and anonymous channels (e.g. Tor). The ideal functionality `F_ZeroCred` keeps its
own bookkeeping (introduced by the functionality, not borrowed from the
construction):

- `Reg` 鈥?a set of credential records. Each record has an abstract handle `cid`
  with: owner party `P`, attributes `(a_s, a_p)`, and a status flag
  `status 鈭?{settled, pending}`. A `pending` record additionally stores the
  verifier `vpk` it was presented to, a fresh presentation handle `psid`, and,
  once audited, the authorized `f_a`.
- `Aud` 鈥?authorized audits, each bound to a presentation handle `psid`.

**Interfaces** (each returns `鈯 on a failed lookup; the functionality discloses
to the adversary `A` only the items marked *Leak*):

- **Mint** from `P` with `a_s`: create `cid` with `status := settled` (the public
  attributes `a_p` are attached at issuance). *Leak:* `(Minted, a_p)`.
- **Show** from `P` with `(cid, f_p, vpk)`: require `Reg[cid].status = settled`
  and `f_p(a_s, a_p) = 1`; set `status := pending`, draw a fresh handle `psid`,
  and bind `(vpk, psid)` to the record. *Leak:* `(Shown, f_p, vpk, psid)` 鈥?i.e.
  only *that some owner satisfying `f_p` presented to `vpk` under a fresh,
  unlinkable handle*, with **no** identity and **no** link to `cid` or to any
  earlier record. (`psid` is the abstract analog of the public `nym_v`, 搂11.)
- **Audit** from the verifier owning `vpk` with `(psid, f_a)`: add an entry to
  `Aud` authorizing `f_a` for presentation `psid`. *Leak:* `(Audited, psid, f_a)`.
- **Update** from `P` with `(cid, psid)`: require `Reg[cid].status = pending`
  **and** a matching `Aud` entry for `psid`; set `(a_s, a_p) := f_a(a_s, a_p)`
  and `status := settled`. *Leak:* `(Updated)` 鈥?`psid` is **kept secret**, so
  the update is unlinkable to the presentation.

**Security goals captured (all expressed over formal symbols only):**
- *Correctness* 鈥?honest `MintVfy/ShowVfy/AudVfy/UpdVfy` accept exactly the
  outputs of honest `Mint/Show/Audit/Update`.
- *Unforgeability* 鈥?every `pubstate`/`audstate` accepted by
  `ShowVfy/AudVfy/UpdVfy` corresponds to a record/transition present in
  `Reg`/`Aud`; no party obtains an accepting token without the matching
  functionality call.
- *Anonymity / unlinkability* 鈥?`A`'s entire view is reproducible from the
  *Leak* list; since the `Show`/`Update` leaks carry neither owner identity nor
  `cid`, no two transitions of the same owner can be linked. The verifier learns
  `psid` at `Show`/`Audit` (it must, to sign the right presentation) but **not**
  at `Update`, so it cannot link a presentation to its subsequent update.
- *One-time consumption & mandatory update* 鈥?the `status` flag makes each
  record consumable once; a `pending` record can be cleared **only** by `Update`
  with a matching `Aud` entry, so a presentation cannot be repeated without first
  ingesting the audit.

---

## 搂11 Security theorems & proof roadmap

> This section is the **construction/proof layer**: here, and only here, the
> internal variables (`nym_*, cm_*, sn, hd, s_*, k, r, 未`) and the 搂7 relations
> are used to argue that the generic construction realizes the abstract model of
> 搂10.

**Realization mapping (abstract model 鈫?generic construction).** The proof shows
each abstract notion of 搂10 is realized by 搂4鈥撀?:
- `status` flag 鈫?the verifier-pseudonym slot of the outer commitment:
  `settled 鈬?nym_v = NULL`, `pending 鈬?nym_v 鈮?NULL` (R_Show c6, 搂7.2).
- presentation handle `psid` 鈫?the verifier pseudonym `nym_v'`, which is public
  at `Show`/`Audit` (in `pubstate'` / `audstate`) but a private witness at
  `Update` (搂7.3), realizing the secret-`psid`-at-Update requirement.
- one-time consumption 鈫?the spend/audit nullifiers `sn`, `hd` and the on-chain
  sets `SNL`, `HDL` (搂3, 搂8).
- Show鈫擴pdate unlinkability 鈫?`hd` is keyed by the user-secret `s_v` (搂3), and
  every on-chain object is a re-randomized commitment/pseudonym.
- `Reg`/`Aud` membership 鈫?`CDL`/`ADL` accumulator membership.

**Theorem (UC realization).** Under the 搂2 assumptions, the ZeroCred construction
UC-realizes `F_ZeroCred` against static corruption.

**Simulator `Sim`.**
- At `Setup`, `Sim` generates the CRS with both the **simulation trapdoor** and
  the **extraction trapdoor**; it maintains a table mapping simulated real-world
  objects 鈫?ideal objects.
- **Honest parties:** `Sim` produces their on-chain view by *simulating* 蟺
  (zero-knowledge) and replacing `nym_*`, `cm_*`, `sn`, `hd` with
  random/re-randomized values.
- **Corrupt parties:** every adversarial message carries a SNARK proof (or
  signature); `Sim` *extracts* the witness via the SE extractor, looks up the
  corresponding ideal object, and proxies the request to `F_ZeroCred`.

**Hybrid argument (indistinguishability).**
- `H0`: real protocol.
- `H1`: replace every honest 蟺 by a simulated proof 鈥?indistinguishable by ZK.
- `H2`: replace `sn`, `hd` by fresh random values 鈥?in the random-oracle model,
  since their seeds `s_u,s_v` appear on chain only as one-way images (搂3).
- `H3`: replace `cm`, `cm_s` by commitments to random values 鈥?by COM hiding.
- `H4`: replace `nym_*` by re-randomized pseudonyms 鈥?by NYM unlinkability (DDH).
- `H4 鈮 ideal world: the transcript is independent of user identity and of the
  Show鈫擴pdate link (the latter because `hd` is keyed by user-secret `s_v`, 搂3).

**Per-property reductions (game-based corollaries, for the manuscript writeup):**
- *Unforgeability* 鈫?extract a witness from a forging adversary; it must break
  COM binding, forge `Sig` (EUF-CMA), or break `CDL`/`ADL` accumulator soundness.
- *Anonymity* 鈫?the `H0鈥4` chain above.
- *Mandatory update / non-evasion* 鈫?if the adversary presents again without
  updating, then either (a) it reused an `sn` (rejected by `SNL`), or (b) it
  consumed a `nym_v 鈮?NULL` leaf in `Show` (rejected by 搂7.2 c6), or (c) it
  forged `未'` (breaks EUF-CMA). All contradict the assumptions.

**Writeup placement:** Theorem statements + a one-paragraph proof sketch go in
manuscript 搂"Security Definitions and Security Analysis"; full `F_ZeroCred`,
`Sim`, and hybrids go in Supplemental Material C.

---

## 搂12 Changelog & implementation-alignment notes

**Generic-construction fixes applied (manuscript figures):**
1. **R_Show `nym_v = NULL` (consumed state settled)** 鈥?kept as an *implicit
   default* of the generic relation (consumed `pubstate` is a settled credential;
   unassigned 鈬?NULL), **not** written explicitly in the figure, per author
   decision. It still underlies the mandatory-update guarantee in the proof.
2. **Audit / R_Update full `f_a` binding** 鈥?`f_a := (id_{f_a}, 胃_a)`; `未'` signs
   `(nym_v', id_{f_a}, 胃_a)`, and R_Update applies the *same* `f_a` it verifies.
3. **Setup** 鈥?CRS via MPC ceremony / updatable SRS, to match the
   full-decentralization goal.
4. **Ideal functionality: presentation handle `psid`** (搂10) 鈥?`Show` draws and
   leaks `psid`; `Audit` and `Update` take it as input; `Update` keeps it secret.
   Resolves the concurrent-audit ambiguity and the simulator's "which `nym_v'`
   to sign" problem. Abstract analog of the public-at-Show / private-at-Update
   `nym_v'`.
5. **Nullifier PRF in ROM** (Theorem 1, 搂11 H2) 鈥?`sn,hd` are argued pseudorandom
   in the random-oracle model, since their seeds `s_u,s_v` are public only as the
   one-way images `nym_u,nym_v` (standard PRF security assumes a hidden key).
6. **`pubstate'` enumerated in `Show`** 鈥?`pubstate' := (nym_u', sn', cm_s',
   a_p, cm', r', f_p, nym_v', NULL, 蟺')`, making `nym_v'` explicitly public and
   closing the loop with `Audit`'s "obtain `nym_v'` from `pubstate'`".

**Open generic-construction constraint (identified, not yet applied):**
- **R_Show output `nym_v' 鈮?NULL`** 鈥?without it, choosing `s_v' = 0` yields
  `nym_v' = NYM(vpk, 0) = NULL`, so the `Show` output is born *settled* and can
  be re-shown, again bypassing the mandatory update. R_Show must require
  `s_v' 鈮?0` (equivalently `nym_v' 鈮?NULL`) on the **newly formed** state. This
  is a construction-layer constraint only; the 搂10 model is unaffected.

**Concrete-implementation alignment (out of scope for the proof, TODO for code):**
- `circuits/show.go` 鈥?the consumed verifier pseudonym `NymVo*` is currently an
  unconstrained witness; to match 搂7.2 c6 it must be asserted equal to the NULL
  point.
- `schnorr.go` 鈥?the challenge `c_a` currently absorbs `胃_a` but not an explicit
  `id_{f_a}`; to match 搂9/搂7.3 c8 either absorb a function-identity tag into
  `c_a`, or rely on per-module circuit/vk separation as the binding of
  `id_{f_a}` (document whichever is chosen).
