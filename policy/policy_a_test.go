package policy

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
)

// 2^AttrBits, used to build overflow cases.
var twoAttr = new(big.Int).Lsh(big.NewInt(1), AttrBits)

func runUpdate(t *testing.T, circuit, good, bad frontend.Circuit) {
	t.Helper()
	assert := test.NewAssert(t)
	opts := []test.TestingOption{test.WithValidAssignment(good)}
	if bad != nil {
		opts = append(opts, test.WithInvalidAssignment(bad))
	}
	opts = append(opts, test.WithCurves(ecc.BLS12_381), test.WithBackends(backend.GROTH16))
	assert.CheckCircuit(circuit, opts...)
}

// ---- A_ADD ----

type addCircuit struct {
	A, D     frontend.Variable
	Expected frontend.Variable `gnark:",public"`
}

func (c *addCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(AddCircuit(api, c.A, c.D), c.Expected)
	return nil
}

func TestAAdd(t *testing.T) {
	out := AddNative(n(100), n(5))
	if out.Cmp(n(105)) != 0 {
		t.Fatalf("AddNative=%v", out)
	}
	good := &addCircuit{A: 100, D: 5, Expected: 105}
	// overflow: (2^64 - 1) + 2 = 2^64+1 -> range assert fails
	bigA := new(big.Int).Sub(twoAttr, big.NewInt(1))
	bad := &addCircuit{A: bigA, D: 2, Expected: AddNative(bigA, n(2))}
	runUpdate(t, &addCircuit{}, good, bad)
}

// ---- A_AFFINE ----

type affineCircuit struct {
	A, Alpha, Beta frontend.Variable
	Expected       frontend.Variable `gnark:",public"`
}

func (c *affineCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(AffineCircuit(api, c.A, c.Alpha, c.Beta), c.Expected)
	return nil
}

func TestAAffine(t *testing.T) {
	out := AffineNative(n(10), n(3), n(7)) // 37
	good := &affineCircuit{A: 10, Alpha: 3, Beta: 7, Expected: out}
	bigA := new(big.Int).Div(twoAttr, big.NewInt(2)) // ~2^63
	bad := &affineCircuit{A: bigA, Alpha: 4, Beta: 0, Expected: AffineNative(bigA, n(4), n(0))}
	runUpdate(t, &affineCircuit{}, good, bad)
}

// ---- A_LINMAP ----

const lmN = 2

type linMapCircuit struct {
	A        []frontend.Variable
	M        []frontend.Variable
	V        []frontend.Variable
	Expected []frontend.Variable `gnark:",public"`
}

func (c *linMapCircuit) Define(api frontend.API) error {
	out := LinMapCircuit(api, c.A, c.M, c.V)
	for i := range out {
		api.AssertIsEqual(out[i], c.Expected[i])
	}
	return nil
}

func TestALinMap(t *testing.T) {
	a := bigs([]int64{2, 3})
	m := bigs([]int64{1, 1, 0, 2}) // [[1,1],[0,2]]
	v := bigs([]int64{5, 1})
	out := LinMapNative(a, m, v) // [2+3+5, 6+1] = [10,7]
	if out[0].Cmp(n(10)) != 0 || out[1].Cmp(n(7)) != 0 {
		t.Fatalf("LinMapNative=%v", out)
	}
	expVars := func(o []*big.Int) []frontend.Variable {
		r := make([]frontend.Variable, len(o))
		for i := range o {
			r[i] = o[i]
		}
		return r
	}
	circuit := &linMapCircuit{A: make([]frontend.Variable, lmN), M: make([]frontend.Variable, lmN*lmN), V: make([]frontend.Variable, lmN), Expected: make([]frontend.Variable, lmN)}
	good := &linMapCircuit{A: vars([]int64{2, 3}), M: vars([]int64{1, 1, 0, 2}), V: vars([]int64{5, 1}), Expected: expVars(out)}

	// overflow row: M scales a big value beyond 2^64
	bigA := new(big.Int).Sub(twoAttr, big.NewInt(1))
	aOv := []*big.Int{bigA, big.NewInt(0)}
	outOv := LinMapNative(aOv, bigs([]int64{2, 0, 0, 1}), bigs([]int64{0, 0}))
	bad := &linMapCircuit{
		A: []frontend.Variable{bigA, 0}, M: vars([]int64{2, 0, 0, 1}), V: vars([]int64{0, 0}),
		Expected: []frontend.Variable{outOv[0], outOv[1]},
	}
	runUpdate(t, circuit, good, bad)
}

// ---- A_RESET ----

type resetCircuit struct {
	C        frontend.Variable
	Expected frontend.Variable `gnark:",public"`
}

func (c *resetCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(ResetCircuit(api, c.C), c.Expected)
	return nil
}

func TestAReset(t *testing.T) {
	good := &resetCircuit{C: 0, Expected: 0}
	bad := &resetCircuit{C: twoAttr, Expected: twoAttr} // c >= 2^64 -> range fail
	runUpdate(t, &resetCircuit{}, good, bad)
}

// ---- A_MUL ----

type mulCircuit struct {
	A, G     frontend.Variable
	Expected frontend.Variable `gnark:",public"`
}

func (c *mulCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(MulCircuit(api, c.A, c.G), c.Expected)
	return nil
}

func TestAMul(t *testing.T) {
	out := MulNative(n(6), n(7)) // 42
	good := &mulCircuit{A: 6, G: 7, Expected: out}
	bigA := new(big.Int).Div(twoAttr, big.NewInt(2))
	bad := &mulCircuit{A: bigA, G: 4, Expected: MulNative(bigA, n(4))} // ~2^65 -> range fail
	runUpdate(t, &mulCircuit{}, good, bad)
}

// ---- A_PIECEWISE ----

type pieceCircuit struct {
	A, Bp, D0, D1 frontend.Variable
	Expected      frontend.Variable `gnark:",public"`
}

func (c *pieceCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(PiecewiseCircuit(api, c.A, c.Bp, c.D0, c.D1), c.Expected)
	return nil
}

func TestAPiecewise(t *testing.T) {
	// a<=bp branch
	o1 := PiecewiseNative(n(5), n(10), n(100), n(1)) // 5<=10 -> 5+100=105
	if o1.Cmp(n(105)) != 0 {
		t.Fatalf("piecewise lo=%v", o1)
	}
	good1 := &pieceCircuit{A: 5, Bp: 10, D0: 100, D1: 1, Expected: o1}
	runUpdate(t, &pieceCircuit{}, good1, nil)
	// a>bp branch
	o2 := PiecewiseNative(n(20), n(10), n(100), n(1)) // 20>10 -> 20+1=21
	if o2.Cmp(n(21)) != 0 {
		t.Fatalf("piecewise hi=%v", o2)
	}
	good2 := &pieceCircuit{A: 20, Bp: 10, D0: 100, D1: 1, Expected: o2}
	runUpdate(t, &pieceCircuit{}, good2, nil)
}

// ---- A_HASHCHAIN ----

type hashChainCircuit struct {
	A        frontend.Variable
	Expected frontend.Variable `gnark:",public"`
}

func (c *hashChainCircuit) Define(api frontend.API) error {
	got, err := HashChainCircuit(api, c.A)
	if err != nil {
		return err
	}
	api.AssertIsEqual(got, c.Expected)
	return nil
}

func TestAHashChain(t *testing.T) {
	assert := test.NewAssert(t)
	out := HashChainNative(n(12345))
	frToBig := func(e fr.Element) *big.Int {
		var b big.Int
		e.BigInt(&b)
		return &b
	}
	good := &hashChainCircuit{A: 12345, Expected: frToBig(out)}
	bad := &hashChainCircuit{A: 12345, Expected: new(big.Int).Add(frToBig(out), big.NewInt(1))}
	assert.CheckCircuit(&hashChainCircuit{},
		test.WithValidAssignment(good),
		test.WithInvalidAssignment(bad),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16))
}
