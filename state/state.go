// Package state defines the three fixed-layout credential state objects of the
// manuscript (Fig. Structure of the credential) as explicit Go structs whose
// field names mirror the paper symbols.
//
// A credential always carries the FULL struct; fields not yet meaningful at a
// given phase are typed sentinels (zero scalar, (0,0) point, nil proof) so the
// layout stays stable across Mint -> Show -> Update.
//
// Deviation (intentional, follows the manuscript concrete
// construction which takes precedence): a pseudonym / public key is TWO Jubjub
// points, so NymU, NymV and UPK use the Nym pair type, not a single Point.
package state

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	"zerocred/commit"
	"zerocred/ec"
)

const (
	Ns = 16 // private attribute count (compile-time; part of circuit identity)
	Np = 4  // public attribute count  (compile-time; part of circuit identity)
)

// Scalar is an element of F_r (BLS12-381 scalar field). Jubjub scalars (usk, s_u,
// s_v, z_a) are < 鈩?< r, so they round-trip through Scalar losslessly.
type Scalar = fr.Element

// Point is an affine Jubjub point (x, y).
type Point = ec.Point

// Nym is a pseudonym / public key: a pair of Jubjub points (P1, P2).
type Nym = commit.Nym

// PolicyParams is 胃_p or 胃_a (size depends on the policy module).
type PolicyParams = []fr.Element

// Delta is the verifier Schnorr authorization 未 = (R_a, z_a).
type Delta struct {
	R Point  // R_a
	Z Scalar // z_a (mod 鈩?
}

// PriState is pristate: (usk, upk, a_s, k, s_u, s_v). Held locally; never published.
type PriState struct {
	USK Scalar     // usk 鈥?user secret key
	UPK Nym        // upk = (upk_1, upk_2); upk_2 = usk 路 upk_1
	As  [Ns]Scalar // a_s 鈥?private attributes
	K   Scalar     // k   鈥?inner-commitment randomness
	Su  Scalar     // s_u 鈥?nym_u / sn randomizer
	Sv  Scalar     // s_v 鈥?nym_v / hd randomizer (0 at Mint/after Update)
}

// PubState is pubstate: (nym_u, sn, cm_s, a_p, cm, r, f, nym_v, hd, 蟺). Published.
type PubState struct {
	NymU Nym           // nym_u
	SN   Scalar        // sn  鈥?serial-number nullifier
	CmS  Scalar        // cm_s
	Ap   [Np]Scalar    // a_p 鈥?public attributes
	Cm   Scalar        // cm
	R    Scalar        // r   鈥?outer-commitment randomness
	F    PolicyParams  // f   鈥?胃_p after Show, 胃_a after Update
	NymV Nym           // nym_v ((0,0),(0,0)) at Mint/after Update
	HD   Scalar        // hd  鈥?audit-handle nullifier
	Pi   groth16.Proof // 蟺   鈥?Groth16 proof of the transition
}

// AudState is audstate: (nym_v, f_a, 未). Published by the verifier after Show.
type AudState struct {
	NymV  Nym          // nym_v 鈥?must equal pubstate'.NymV
	Fa    PolicyParams // f_a   鈥?audit/update policy 胃_a
	Delta Delta        // 未     鈥?(R_a, z_a)
}
