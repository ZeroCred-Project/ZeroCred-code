package policy

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
	"zerocred/merkle"
)

// non-default attribute counts, to exercise variable N_s / N_p
const (
	ifNS = 5
	ifNP = 3
)

func vSlice(xs []*big.Int) []frontend.Variable {
	out := make([]frontend.Variable, len(xs))
	for i := range xs {
		out[i] = xs[i]
	}
	return out
}

// ---- generic f_p runner ----

type fpIfaceCircuit struct {
	AS    []frontend.Variable
	AP    []frontend.Variable
	Theta []frontend.Variable
	Aux   []frontend.Variable
	mod   FP
}

func (c *fpIfaceCircuit) Define(api frontend.API) error {
	ok, err := c.mod.EvalCircuit(api, c.AS, c.AP, c.Theta, c.Aux)
	if err != nil {
		return err
	}
	api.AssertIsEqual(ok, 1)
	return nil
}

func runFP(t *testing.T, mod FP, aS, aP, theta, aux []*big.Int, wantPass bool) {
	t.Helper()
	if got := mod.EvalNative(aS, aP, theta, aux); got != wantPass {
		t.Fatalf("%T EvalNative=%v want %v", mod, got, wantPass)
	}
	assert := test.NewAssert(t)
	nT := mod.NTheta(len(aS), len(aP))
	nA := mod.NAux(len(aS), len(aP))
	tmpl := &fpIfaceCircuit{
		AS: make([]frontend.Variable, len(aS)), AP: make([]frontend.Variable, len(aP)),
		Theta: make([]frontend.Variable, nT), Aux: make([]frontend.Variable, nA), mod: mod,
	}
	asg := &fpIfaceCircuit{AS: vSlice(aS), AP: vSlice(aP), Theta: vSlice(theta), Aux: vSlice(aux), mod: mod}
	opt := []test.TestingOption{test.WithCurves(ecc.BLS12_381), test.WithBackends(backend.GROTH16)}
	if wantPass {
		assert.CheckCircuit(tmpl, append([]test.TestingOption{test.WithValidAssignment(asg)}, opt...)...)
	} else {
		assert.CheckCircuit(tmpl, append([]test.TestingOption{test.WithInvalidAssignment(asg)}, opt...)...)
	}
}

// ---- generic f_a runner ----

type faIfaceCircuit struct {
	AS, AP, Theta, Aux []frontend.Variable
	ExpS, ExpP         []frontend.Variable
	mod                FA
}

func (c *faIfaceCircuit) Define(api frontend.API) error {
	oS, oP, err := c.mod.EvalCircuit(api, c.AS, c.AP, c.Theta, c.Aux)
	if err != nil {
		return err
	}
	for i := range oS {
		api.AssertIsEqual(oS[i], c.ExpS[i])
	}
	for i := range oP {
		api.AssertIsEqual(oP[i], c.ExpP[i])
	}
	return nil
}

func runFA(t *testing.T, mod FA, aS, aP, theta, aux []*big.Int) {
	t.Helper()
	oS, oP := mod.EvalNative(aS, aP, theta, aux)
	assert := test.NewAssert(t)
	nT := mod.NTheta(len(aS), len(aP))
	nA := mod.NAux(len(aS), len(aP))
	tmpl := &faIfaceCircuit{
		AS: make([]frontend.Variable, len(aS)), AP: make([]frontend.Variable, len(aP)),
		Theta: make([]frontend.Variable, nT), Aux: make([]frontend.Variable, nA),
		ExpS: make([]frontend.Variable, len(aS)), ExpP: make([]frontend.Variable, len(aP)), mod: mod,
	}
	asg := &faIfaceCircuit{
		AS: vSlice(aS), AP: vSlice(aP), Theta: vSlice(theta), Aux: vSlice(aux),
		ExpS: vSlice(oS), ExpP: vSlice(oP), mod: mod,
	}
	assert.CheckCircuit(tmpl, test.WithValidAssignment(asg),
		test.WithCurves(ecc.BLS12_381), test.WithBackends(backend.GROTH16))
}

// ---- tests across the uniform interface (variable nS=5, nP=3) ----

func TestFP_Iface(t *testing.T) {
	aS := bigs([]int64{30, 1, 2, 3, 4}) // nS=5
	aP := bigs([]int64{9, 9, 9})        // nP=3

	// Threshold on aS[0] >= 18
	runFP(t, Threshold{J: 0}, aS, aP, bigs([]int64{18}), nil, true)
	runFP(t, Threshold{J: 0}, aS, aP, bigs([]int64{31}), nil, false)

	// Linear over (aS鈥朼P): coeffs (8) 鈥?bound
	coeffsAndB := bigs([]int64{1, 0, 0, 0, 0, 0, 0, 0, 30}) // 1*aS[0]=30 >= 30
	runFP(t, Linear{}, aS, aP, coeffsAndB, nil, true)

	// Membership: aS[2]=2 in a set
	depth := 5
	tr := merkle.NewTree(depth)
	for _, v := range []int64{2, 5, 8, 13} {
		var e fr.Element
		e.SetUint64(uint64(v))
		tr.Append(e)
	}
	root := tr.Root()
	sibs, bits := tr.Prove(0) // value 2 at index 0
	aux := make([]*big.Int, 2*depth)
	for i := 0; i < depth; i++ {
		var b big.Int
		sibs[i].BigInt(&b)
		aux[i] = &b
		if bits[i] {
			aux[depth+i] = big.NewInt(1)
		} else {
			aux[depth+i] = big.NewInt(0)
		}
	}
	var rb big.Int
	root.BigInt(&rb)
	runFP(t, Membership{J: 2, Depth: depth}, aS, aP, []*big.Int{&rb}, aux, true)
}

func TestFA_Iface(t *testing.T) {
	aS := bigs([]int64{30, 1, 2, 3, 4})
	aP := bigs([]int64{9, 9, 9})

	runFA(t, Add{J: 1}, aS, aP, bigs([]int64{100}), nil)             // aS[1]=101
	runFA(t, Affine{J: 0}, aS, aP, bigs([]int64{2, 5}), nil)         // aS[0]=65
	runFA(t, Reset{J: 4}, aS, aP, bigs([]int64{0}), nil)             // aS[4]=0
	runFA(t, Mul{J: 2}, aS, aP, bigs([]int64{7}), nil)               // aS[2]=14
	runFA(t, Piecewise{J: 3}, aS, aP, bigs([]int64{10, 1, 99}), nil) // 3<=10 -> +1
	runFA(t, HashChain{J: 0}, aS, aP, nil, nil)

	// LinMap over full aS (nS=5): identity matrix + v=0 -> aS unchanged
	m := make([]int64, ifNS*ifNS)
	for i := 0; i < ifNS; i++ {
		m[i*ifNS+i] = 1
	}
	theta := append(bigs(m), bigs(make([]int64, ifNS))...)
	runFA(t, LinMap{}, aS, aP, theta, nil)
}
