package policy

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"
	"zerocred/poseidon"
)

// PolicyA enumerates the update-function modules.
type PolicyA int

const (
	A_ADD PolicyA = iota
	A_AFFINE
	A_LINMAP
	A_RESET
	A_MUL
	A_PIECEWISE
	A_HASHCHAIN
)

// AssertAttrRange constrains x < 2^AttrBits (overflow guard).
func AssertAttrRange(api frontend.API, x frontend.Variable) {
	api.ToBinary(x, AttrBits)
}

func toFr(a *big.Int) fr.Element {
	var e fr.Element
	e.SetBigInt(a)
	return e
}

// ---------------------------------------------------------------------------
// A_ADD: a'' = a' + d
// ---------------------------------------------------------------------------

func AddNative(a, d *big.Int) *big.Int { return new(big.Int).Add(a, d) }

func AddCircuit(api frontend.API, a, d frontend.Variable) frontend.Variable {
	out := api.Add(a, d)
	AssertAttrRange(api, out)
	return out
}

// ---------------------------------------------------------------------------
// A_AFFINE: a'' = 伪路a' + 尾
// ---------------------------------------------------------------------------

func AffineNative(a, alpha, beta *big.Int) *big.Int {
	return new(big.Int).Add(new(big.Int).Mul(alpha, a), beta)
}

func AffineCircuit(api frontend.API, a, alpha, beta frontend.Variable) frontend.Variable {
	out := api.Add(api.Mul(alpha, a), beta)
	AssertAttrRange(api, out)
	return out
}

// ---------------------------------------------------------------------------
// A_LINMAP: a'' = M路a' + v   (M is n脳n row-major, a'/v length n)
// ---------------------------------------------------------------------------

func LinMapNative(a, mFlat, v []*big.Int) []*big.Int {
	nn := len(a)
	out := make([]*big.Int, nn)
	for i := 0; i < nn; i++ {
		acc := new(big.Int).Set(v[i])
		for j := 0; j < nn; j++ {
			acc.Add(acc, new(big.Int).Mul(mFlat[i*nn+j], a[j]))
		}
		out[i] = acc
	}
	return out
}

func LinMapCircuit(api frontend.API, a, mFlat, v []frontend.Variable) []frontend.Variable {
	nn := len(a)
	out := make([]frontend.Variable, nn)
	for i := 0; i < nn; i++ {
		acc := v[i]
		for j := 0; j < nn; j++ {
			acc = api.Add(acc, api.Mul(mFlat[i*nn+j], a[j]))
		}
		AssertAttrRange(api, acc)
		out[i] = acc
	}
	return out
}

// ---------------------------------------------------------------------------
// A_RESET: a'' = c
// ---------------------------------------------------------------------------

func ResetNative(c *big.Int) *big.Int { return new(big.Int).Set(c) }

func ResetCircuit(api frontend.API, c frontend.Variable) frontend.Variable {
	AssertAttrRange(api, c)
	return c
}

// ---------------------------------------------------------------------------
// A_MUL (non-linear): a'' = a' 路 g
// ---------------------------------------------------------------------------

func MulNative(a, g *big.Int) *big.Int { return new(big.Int).Mul(a, g) }

func MulCircuit(api frontend.API, a, g frontend.Variable) frontend.Variable {
	out := api.Mul(a, g)
	AssertAttrRange(api, out)
	return out
}

// ---------------------------------------------------------------------------
// A_PIECEWISE (non-linear): a'' = a' + (a' <= bp ? d0 : d1)
// ---------------------------------------------------------------------------

func PiecewiseNative(a, bp, d0, d1 *big.Int) *big.Int {
	if a.Cmp(bp) <= 0 {
		return new(big.Int).Add(a, d0)
	}
	return new(big.Int).Add(a, d1)
}

func PiecewiseCircuit(api frontend.API, a, bp, d0, d1 frontend.Variable) frontend.Variable {
	sel := cmpr(api, smallBits).IsLessEq(a, bp) // 1 iff a <= bp
	delta := api.Select(sel, d0, d1)
	out := api.Add(a, delta)
	AssertAttrRange(api, out)
	return out
}

// ---------------------------------------------------------------------------
// A_HASHCHAIN (non-linear): a'' = Poseidon(a')  (opaque epoch tag; NOT range-bounded)
// ---------------------------------------------------------------------------

func HashChainNative(a *big.Int) fr.Element {
	return poseidon.HashNative(toFr(a))
}

func HashChainCircuit(api frontend.API, a frontend.Variable) (frontend.Variable, error) {
	return poseidon.HashCircuit(api, a)
}
