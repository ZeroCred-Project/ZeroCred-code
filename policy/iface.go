package policy

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"
	"zerocred/merkle"
)

// FP is the uniform presentation-predicate interface.
//
// Every f_p module has the SAME signature: it consumes the full private vector
// aS (len N_s), the full public vector aP (len N_p), a public parameter block
// 胃_p, and an optional private auxiliary witness aux; it returns a Boolean that
// the caller constrains to 1. Sizes are reported as functions of (nS,nP) so
// N_s/N_p stay variable and the caller can allocate 胃/aux at compile time.
type FP interface {
	NTheta(nS, nP int) int
	NAux(nS, nP int) int
	EvalNative(aS, aP, theta, aux []*big.Int) bool
	EvalCircuit(api frontend.API, aS, aP, theta, aux []frontend.Variable) (frontend.Variable, error)
}

// FA is the uniform update-function interface. Same input shape as
// FP; returns the new attribute vectors (aS鈥?, aP鈥?. Unchanged entries are
// copied through.
type FA interface {
	NTheta(nS, nP int) int
	NAux(nS, nP int) int
	EvalNative(aS, aP, theta, aux []*big.Int) (aSout, aPout []*big.Int)
	EvalCircuit(api frontend.API, aS, aP, theta, aux []frontend.Variable) (aSout, aPout []frontend.Variable, err error)
}

// ---- small helpers ----

func frFromBig(a *big.Int) fr.Element {
	var e fr.Element
	e.SetBigInt(a)
	return e
}

func copyBig(xs []*big.Int) []*big.Int {
	out := make([]*big.Int, len(xs))
	for i := range xs {
		out[i] = new(big.Int).Set(xs[i])
	}
	return out
}

func copyVar(xs []frontend.Variable) []frontend.Variable {
	out := make([]frontend.Variable, len(xs))
	copy(out, xs)
	return out
}

// =====================  f_p modules (uniform)  =====================

// Threshold: aS[J] >= 胃[0].
type Threshold struct{ J int }

func (Threshold) NTheta(_, _ int) int { return 1 }
func (Threshold) NAux(_, _ int) int   { return 0 }
func (m Threshold) EvalNative(aS, _, theta, _ []*big.Int) bool {
	return ThresholdNative(aS[m.J], theta[0])
}
func (m Threshold) EvalCircuit(api frontend.API, aS, _, theta, _ []frontend.Variable) (frontend.Variable, error) {
	return ThresholdCircuit(api, aS[m.J], theta[0]), nil
}

// Range: 胃[0] <= aS[J] <= 胃[1].
type Range struct{ J int }

func (Range) NTheta(_, _ int) int { return 2 }
func (Range) NAux(_, _ int) int   { return 0 }
func (m Range) EvalNative(aS, _, theta, _ []*big.Int) bool {
	return RangeNative(aS[m.J], theta[0], theta[1])
}
func (m Range) EvalCircuit(api frontend.API, aS, _, theta, _ []frontend.Variable) (frontend.Variable, error) {
	return RangeCircuit(api, aS[m.J], theta[0], theta[1]), nil
}

// Linear: <胃[:nS+nP], (aS鈥朼P)> >= 胃[nS+nP].
type Linear struct{}

func (Linear) NTheta(nS, nP int) int { return nS + nP + 1 }
func (Linear) NAux(_, _ int) int     { return 0 }
func (Linear) EvalNative(aS, aP, theta, _ []*big.Int) bool {
	xs := append(copyBig(aS), copyBig(aP)...)
	n := len(xs)
	return LinearNative(xs, theta[:n], theta[n])
}
func (Linear) EvalCircuit(api frontend.API, aS, aP, theta, _ []frontend.Variable) (frontend.Variable, error) {
	xs := append(copyVar(aS), copyVar(aP)...)
	n := len(xs)
	return LinearCircuit(api, xs, theta[:n], theta[n]), nil
}

// Equality: aS[Idxs[i]] == 胃[i] for all i (selective disclosure).
type Equality struct{ Idxs []int }

func (m Equality) NTheta(_, _ int) int { return len(m.Idxs) }
func (Equality) NAux(_, _ int) int     { return 0 }
func (m Equality) EvalNative(aS, _, theta, _ []*big.Int) bool {
	xs := make([]*big.Int, len(m.Idxs))
	for i, j := range m.Idxs {
		xs[i] = aS[j]
	}
	return EqualityNative(xs, theta)
}
func (m Equality) EvalCircuit(api frontend.API, aS, _, theta, _ []frontend.Variable) (frontend.Variable, error) {
	xs := make([]frontend.Variable, len(m.Idxs))
	for i, j := range m.Idxs {
		xs[i] = aS[j]
	}
	return EqualityCircuit(api, xs, theta), nil
}

// Poly: 危 胃[:Deg+1]_i 路 aS[J]^i >= 胃[Deg+1].
type Poly struct {
	J   int
	Deg int
}

func (m Poly) NTheta(_, _ int) int { return m.Deg + 2 }
func (Poly) NAux(_, _ int) int     { return 0 }
func (m Poly) EvalNative(aS, _, theta, _ []*big.Int) bool {
	return PolyNative(aS[m.J], theta[:m.Deg+1], theta[m.Deg+1])
}
func (m Poly) EvalCircuit(api frontend.API, aS, _, theta, _ []frontend.Variable) (frontend.Variable, error) {
	return PolyCircuit(api, aS[m.J], theta[:m.Deg+1], theta[m.Deg+1]), nil
}

// Membership: aS[J] 鈭?Set, root = 胃[0], path = aux (Depth siblings 鈥?Depth bits).
type Membership struct {
	J     int
	Depth int
}

func (Membership) NTheta(_, _ int) int { return 1 }
func (m Membership) NAux(_, _ int) int { return 2 * m.Depth }
func (m Membership) EvalNative(aS, _, theta, aux []*big.Int) bool {
	sibs := make([]fr.Element, m.Depth)
	bits := make([]bool, m.Depth)
	for i := 0; i < m.Depth; i++ {
		sibs[i] = frFromBig(aux[i])
		bits[i] = aux[m.Depth+i].Sign() != 0
	}
	got := merkle.CalcRootNative(frFromBig(aS[m.J]), sibs, bits)
	root := frFromBig(theta[0])
	return got.Equal(&root)
}
func (m Membership) EvalCircuit(api frontend.API, aS, _, theta, aux []frontend.Variable) (frontend.Variable, error) {
	return MembershipCircuit(api, aS[m.J], aux[:m.Depth], aux[m.Depth:2*m.Depth], theta[0])
}

// Lookup: aS[J] 鈭?胃 (table of M entries).
type Lookup struct {
	J int
	M int
}

func (m Lookup) NTheta(_, _ int) int { return m.M }
func (Lookup) NAux(_, _ int) int     { return 0 }
func (m Lookup) EvalNative(aS, _, theta, _ []*big.Int) bool {
	return LookupNative(aS[m.J], theta)
}
func (m Lookup) EvalCircuit(api frontend.API, aS, _, theta, _ []frontend.Variable) (frontend.Variable, error) {
	return LookupCircuit(api, aS[m.J], theta), nil
}

// =====================  f_a modules (uniform)  =====================

// Add: aS[J] += 胃[0].
type Add struct{ J int }

func (Add) NTheta(_, _ int) int { return 1 }
func (Add) NAux(_, _ int) int   { return 0 }
func (m Add) EvalNative(aS, aP, theta, _ []*big.Int) ([]*big.Int, []*big.Int) {
	o := copyBig(aS)
	o[m.J] = AddNative(aS[m.J], theta[0])
	return o, copyBig(aP)
}
func (m Add) EvalCircuit(api frontend.API, aS, aP, theta, _ []frontend.Variable) ([]frontend.Variable, []frontend.Variable, error) {
	o := copyVar(aS)
	o[m.J] = AddCircuit(api, aS[m.J], theta[0])
	return o, copyVar(aP), nil
}

// Affine: aS[J] = 胃[0]路aS[J] + 胃[1].
type Affine struct{ J int }

func (Affine) NTheta(_, _ int) int { return 2 }
func (Affine) NAux(_, _ int) int   { return 0 }
func (m Affine) EvalNative(aS, aP, theta, _ []*big.Int) ([]*big.Int, []*big.Int) {
	o := copyBig(aS)
	o[m.J] = AffineNative(aS[m.J], theta[0], theta[1])
	return o, copyBig(aP)
}
func (m Affine) EvalCircuit(api frontend.API, aS, aP, theta, _ []frontend.Variable) ([]frontend.Variable, []frontend.Variable, error) {
	o := copyVar(aS)
	o[m.J] = AffineCircuit(api, aS[m.J], theta[0], theta[1])
	return o, copyVar(aP), nil
}

// LinMap: aS鈥?= M路aS' + v, with 胃 = M (nS脳nS row-major) 鈥?v (nS).
type LinMap struct{}

func (LinMap) NTheta(nS, _ int) int { return nS*nS + nS }
func (LinMap) NAux(_, _ int) int    { return 0 }
func (LinMap) EvalNative(aS, aP, theta, _ []*big.Int) ([]*big.Int, []*big.Int) {
	nS := len(aS)
	return LinMapNative(aS, theta[:nS*nS], theta[nS*nS:]), copyBig(aP)
}
func (LinMap) EvalCircuit(api frontend.API, aS, aP, theta, _ []frontend.Variable) ([]frontend.Variable, []frontend.Variable, error) {
	nS := len(aS)
	return LinMapCircuit(api, aS, theta[:nS*nS], theta[nS*nS:]), copyVar(aP), nil
}

// Reset: aS[J] = 胃[0].
type Reset struct{ J int }

func (Reset) NTheta(_, _ int) int { return 1 }
func (Reset) NAux(_, _ int) int   { return 0 }
func (m Reset) EvalNative(aS, aP, theta, _ []*big.Int) ([]*big.Int, []*big.Int) {
	o := copyBig(aS)
	o[m.J] = ResetNative(theta[0])
	return o, copyBig(aP)
}
func (m Reset) EvalCircuit(api frontend.API, aS, aP, theta, _ []frontend.Variable) ([]frontend.Variable, []frontend.Variable, error) {
	o := copyVar(aS)
	o[m.J] = ResetCircuit(api, theta[0])
	return o, copyVar(aP), nil
}

// Mul: aS[J] *= 胃[0].
type Mul struct{ J int }

func (Mul) NTheta(_, _ int) int { return 1 }
func (Mul) NAux(_, _ int) int   { return 0 }
func (m Mul) EvalNative(aS, aP, theta, _ []*big.Int) ([]*big.Int, []*big.Int) {
	o := copyBig(aS)
	o[m.J] = MulNative(aS[m.J], theta[0])
	return o, copyBig(aP)
}
func (m Mul) EvalCircuit(api frontend.API, aS, aP, theta, _ []frontend.Variable) ([]frontend.Variable, []frontend.Variable, error) {
	o := copyVar(aS)
	o[m.J] = MulCircuit(api, aS[m.J], theta[0])
	return o, copyVar(aP), nil
}

// Piecewise: aS[J] += (aS[J] <= 胃[0] ? 胃[1] : 胃[2]).
type Piecewise struct{ J int }

func (Piecewise) NTheta(_, _ int) int { return 3 }
func (Piecewise) NAux(_, _ int) int   { return 0 }
func (m Piecewise) EvalNative(aS, aP, theta, _ []*big.Int) ([]*big.Int, []*big.Int) {
	o := copyBig(aS)
	o[m.J] = PiecewiseNative(aS[m.J], theta[0], theta[1], theta[2])
	return o, copyBig(aP)
}
func (m Piecewise) EvalCircuit(api frontend.API, aS, aP, theta, _ []frontend.Variable) ([]frontend.Variable, []frontend.Variable, error) {
	o := copyVar(aS)
	o[m.J] = PiecewiseCircuit(api, aS[m.J], theta[0], theta[1], theta[2])
	return o, copyVar(aP), nil
}

// HashChain: aS[J] = Poseidon(aS[J]) (opaque epoch tag, not range-bounded).
type HashChain struct{ J int }

func (HashChain) NTheta(_, _ int) int { return 0 }
func (HashChain) NAux(_, _ int) int   { return 0 }
func (m HashChain) EvalNative(aS, aP, _, _ []*big.Int) ([]*big.Int, []*big.Int) {
	o := copyBig(aS)
	h := HashChainNative(aS[m.J])
	var b big.Int
	h.BigInt(&b)
	o[m.J] = &b
	return o, copyBig(aP)
}
func (m HashChain) EvalCircuit(api frontend.API, aS, aP, _, _ []frontend.Variable) ([]frontend.Variable, []frontend.Variable, error) {
	o := copyVar(aS)
	h, err := HashChainCircuit(api, aS[m.J])
	if err != nil {
		return nil, nil, err
	}
	o[m.J] = h
	return o, copyVar(aP), nil
}
