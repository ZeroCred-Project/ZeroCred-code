// Package policy implements the selectable f_p / f_a policy modules.
//
// Each module has a native reference (Go, over *big.Int integers) and an
// in-circuit gadget; the tests check they agree and that violating inputs are
// rejected. Attributes are integers in [0, 2^AttrBits); comparisons use
// std/math/cmp bounded comparators.
package policy

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/cmp"
	"zerocred/merkle"
)

// AttrBits is the attribute bit-width.
const AttrBits = 64

// PolicyP enumerates the presentation-predicate modules.
type PolicyP int

const (
	P_THRESHOLD PolicyP = iota
	P_RANGE
	P_LINEAR
	P_EQUALITY
	P_POLY
	P_MEMBERSHIP
	P_LOOKUP
)

// cmpr builds a bounded comparator whose operands' absolute difference fits in
// bitLen bits.
func cmpr(api frontend.API, bitLen int) *cmp.BoundedComparator {
	return cmp.NewBoundedComparator(api, new(big.Int).Lsh(big.NewInt(1), uint(bitLen)), false)
}

const (
	smallBits = 70  // single attributes / small sums (< 2^64 each)
	wideBits  = 200 // inner products / polynomials
)

// ---------------------------------------------------------------------------
// P_THRESHOLD: a >= t
// ---------------------------------------------------------------------------

func ThresholdNative(a, t *big.Int) bool { return a.Cmp(t) >= 0 }

func ThresholdCircuit(api frontend.API, a, t frontend.Variable) frontend.Variable {
	return cmpr(api, smallBits).IsLessEq(t, a) // 1 iff t <= a
}

// ---------------------------------------------------------------------------
// P_RANGE: lo <= a <= hi
// ---------------------------------------------------------------------------

func RangeNative(a, lo, hi *big.Int) bool { return a.Cmp(lo) >= 0 && a.Cmp(hi) <= 0 }

func RangeCircuit(api frontend.API, a, lo, hi frontend.Variable) frontend.Variable {
	c := cmpr(api, smallBits)
	return api.And(c.IsLessEq(lo, a), c.IsLessEq(a, hi))
}

// ---------------------------------------------------------------------------
// P_LINEAR: <coeffs, xs> >= b
// ---------------------------------------------------------------------------

func LinearNative(xs, coeffs []*big.Int, b *big.Int) bool {
	acc := new(big.Int)
	for i := range xs {
		acc.Add(acc, new(big.Int).Mul(coeffs[i], xs[i]))
	}
	return acc.Cmp(b) >= 0
}

func LinearCircuit(api frontend.API, xs, coeffs []frontend.Variable, b frontend.Variable) frontend.Variable {
	acc := frontend.Variable(0)
	for i := range xs {
		acc = api.Add(acc, api.Mul(coeffs[i], xs[i]))
	}
	return cmpr(api, wideBits).IsLessEq(b, acc) // 1 iff b <= acc
}

// ---------------------------------------------------------------------------
// P_EQUALITY: selective disclosure, selected attrs equal claimed values
// ---------------------------------------------------------------------------

func EqualityNative(xs, vals []*big.Int) bool {
	for i := range xs {
		if xs[i].Cmp(vals[i]) != 0 {
			return false
		}
	}
	return true
}

func EqualityCircuit(api frontend.API, xs, vals []frontend.Variable) frontend.Variable {
	ok := frontend.Variable(1)
	for i := range xs {
		eq := api.IsZero(api.Sub(xs[i], vals[i]))
		ok = api.And(ok, eq)
	}
	return ok
}

// ---------------------------------------------------------------------------
// P_POLY (non-linear): 危 c_i 路 a^i >= b   (coeffs = [c0, c1, ..., cd])
// ---------------------------------------------------------------------------

func PolyNative(a *big.Int, coeffs []*big.Int, b *big.Int) bool {
	acc := new(big.Int)
	for i := len(coeffs) - 1; i >= 0; i-- {
		acc.Mul(acc, a)
		acc.Add(acc, coeffs[i])
	}
	return acc.Cmp(b) >= 0
}

func PolyCircuit(api frontend.API, a frontend.Variable, coeffs []frontend.Variable, b frontend.Variable) frontend.Variable {
	acc := frontend.Variable(0)
	for i := len(coeffs) - 1; i >= 0; i-- {
		acc = api.Add(api.Mul(acc, a), coeffs[i])
	}
	return cmpr(api, wideBits).IsLessEq(b, acc)
}

// ---------------------------------------------------------------------------
// P_MEMBERSHIP (non-linear): a 鈭?Set, proven by a Poseidon-Merkle path
// ---------------------------------------------------------------------------

// Native membership is established by building the set as a merkle.Tree and
// checking the element's path (see the merkle package); there is no separate
// native function here.

// MembershipCircuit returns 1 iff folding leaf with (siblings,indexBits) yields root.
func MembershipCircuit(api frontend.API, leaf frontend.Variable, siblings, indexBits []frontend.Variable, root frontend.Variable) (frontend.Variable, error) {
	got, err := merkle.CalcRootCircuit(api, leaf, siblings, indexBits)
	if err != nil {
		return nil, err
	}
	return api.IsZero(api.Sub(got, root)), nil
}

// ---------------------------------------------------------------------------
// P_LOOKUP (non-linear): a 鈭?table, via the vanishing product 鈭?a - t_i) = 0
// ---------------------------------------------------------------------------

func LookupNative(a *big.Int, table []*big.Int) bool {
	for _, t := range table {
		if a.Cmp(t) == 0 {
			return true
		}
	}
	return false
}

func LookupCircuit(api frontend.API, a frontend.Variable, table []frontend.Variable) frontend.Variable {
	prod := frontend.Variable(1)
	for i := range table {
		prod = api.Mul(prod, api.Sub(a, table[i]))
	}
	return api.IsZero(prod)
}
