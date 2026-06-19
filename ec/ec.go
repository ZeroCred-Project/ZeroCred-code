// Package ec wraps Jubjub (twisted Edwards over BLS12-381) elliptic-curve
// operations, reusing gnark / gnark-crypto. It provides matched native and
// in-circuit scalar multiplication so the rest of ZeroCred (upk, schnorr,
// pseudonyms) can rely on `circuit s鈯橮 == native s路P`.
package ec

import (
	"math/big"

	edwards "github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	"github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	circuitED "github.com/consensys/gnark/std/algebra/native/twistededwards"
)

// CurveID is the embedded Jubjub curve (base field = BLS12-381 scalar field).
const CurveID = twistededwards.BLS12_381

// Point is the native affine representation reused from gnark-crypto.
type Point = edwards.PointAffine

// Base returns the curve base point G.
func Base() Point {
	return edwards.GetEdwardsCurve().Base
}

// Order returns the prime order of the Jubjub subgroup.
func Order() *big.Int {
	o := edwards.GetEdwardsCurve().Order
	return new(big.Int).Set(&o)
}

// ScalarMulNative returns [s]P (native).
func ScalarMulNative(p Point, s *big.Int) Point {
	var out Point
	out.ScalarMultiplication(&p, s)
	return out
}

// ScalarMulBaseNative returns [s]G (native).
func ScalarMulBaseNative(s *big.Int) Point {
	b := Base()
	return ScalarMulNative(b, s)
}

// NewCurve builds the in-circuit Jubjub curve handle. The proving field MUST be
// BLS12-381 (asserted by gnark internally).
func NewCurve(api frontend.API) (circuitED.Curve, error) {
	return circuitED.NewEdCurve(api, CurveID)
}
