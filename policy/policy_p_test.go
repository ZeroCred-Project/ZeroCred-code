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

func n(x int64) *big.Int { return big.NewInt(x) }

// checkBool runs a circuit that asserts `gadget == want`, with want as the
// public output, so a correct gadget is satisfiable and a wrong native
// expectation is not. We assert the gadget equals the NATIVE result, then also
// (separately) assert the policy decision (gadget == 1) for pass/fail framing.
func checkPredicate(t *testing.T, circuit, good frontend.Circuit, bad frontend.Circuit) {
	t.Helper()
	assert := test.NewAssert(t)
	opts := []test.TestingOption{test.WithCurves(ecc.BLS12_381), test.WithBackends(backend.GROTH16)}
	all := []test.TestingOption{test.WithValidAssignment(good)}
	if bad != nil {
		all = append(all, test.WithInvalidAssignment(bad))
	}
	all = append(all, opts...)
	assert.CheckCircuit(circuit, all...)
}

// ---- P_THRESHOLD ----

type thresholdCircuit struct {
	A frontend.Variable
	T frontend.Variable
}

func (c *thresholdCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(ThresholdCircuit(api, c.A, c.T), 1)
	return nil
}

func TestPThreshold(t *testing.T) {
	cases := []struct {
		a, thr int64
		pass   bool
	}{
		{18, 18, true}, {21, 18, true}, {17, 18, false}, {0, 1, false}, {1000, 1, true},
	}
	for _, tc := range cases {
		if got := ThresholdNative(n(tc.a), n(tc.thr)); got != tc.pass {
			t.Fatalf("ThresholdNative(%d,%d)=%v want %v", tc.a, tc.thr, got, tc.pass)
		}
		good := &thresholdCircuit{A: tc.a, T: tc.thr}
		if tc.pass {
			checkPredicate(t, &thresholdCircuit{}, good, nil)
		} else {
			checkPredicate(t, &thresholdCircuit{}, &thresholdCircuit{A: tc.thr, T: tc.thr}, good)
		}
	}
}

// ---- P_RANGE ----

type rangeCircuit struct{ A, Lo, Hi frontend.Variable }

func (c *rangeCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(RangeCircuit(api, c.A, c.Lo, c.Hi), 1)
	return nil
}

func TestPRange(t *testing.T) {
	cases := []struct {
		a, lo, hi int64
		pass      bool
	}{
		{50, 18, 65, true}, {18, 18, 65, true}, {65, 18, 65, true},
		{17, 18, 65, false}, {66, 18, 65, false},
	}
	for _, tc := range cases {
		if got := RangeNative(n(tc.a), n(tc.lo), n(tc.hi)); got != tc.pass {
			t.Fatalf("RangeNative(%d,%d,%d)=%v want %v", tc.a, tc.lo, tc.hi, got, tc.pass)
		}
		good := &rangeCircuit{A: tc.a, Lo: tc.lo, Hi: tc.hi}
		if tc.pass {
			checkPredicate(t, &rangeCircuit{}, good, nil)
		} else {
			checkPredicate(t, &rangeCircuit{}, &rangeCircuit{A: tc.lo, Lo: tc.lo, Hi: tc.hi}, good)
		}
	}
}

// ---- P_LINEAR ----

const linN = 3

type linearCircuit struct {
	Xs     []frontend.Variable
	Coeffs []frontend.Variable
	B      frontend.Variable
}

func (c *linearCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(LinearCircuit(api, c.Xs, c.Coeffs, c.B), 1)
	return nil
}

func vars(xs []int64) []frontend.Variable {
	out := make([]frontend.Variable, len(xs))
	for i, v := range xs {
		out[i] = v
	}
	return out
}
func bigs(xs []int64) []*big.Int {
	out := make([]*big.Int, len(xs))
	for i, v := range xs {
		out[i] = big.NewInt(v)
	}
	return out
}

func TestPLinear(t *testing.T) {
	coeffs := []int64{2, 3, 1}
	cases := []struct {
		xs   []int64
		b    int64
		pass bool
	}{
		{[]int64{10, 10, 10}, 60, true}, // 20+30+10=60 >=60
		{[]int64{10, 10, 10}, 61, false},
		{[]int64{0, 0, 0}, 0, true},
		{[]int64{100, 0, 0}, 200, true}, // 200>=200
		{[]int64{100, 0, 0}, 201, false},
	}
	for _, tc := range cases {
		if got := LinearNative(bigs(tc.xs), bigs(coeffs), n(tc.b)); got != tc.pass {
			t.Fatalf("LinearNative=%v want %v", got, tc.pass)
		}
		circuit := &linearCircuit{Xs: make([]frontend.Variable, linN), Coeffs: make([]frontend.Variable, linN)}
		good := &linearCircuit{Xs: vars(tc.xs), Coeffs: vars(coeffs), B: tc.b}
		if tc.pass {
			checkPredicate(t, circuit, good, nil)
		} else {
			gpass := &linearCircuit{Xs: vars(tc.xs), Coeffs: vars(coeffs), B: 0}
			checkPredicate(t, circuit, gpass, good)
		}
	}
}

// ---- P_EQUALITY ----

const eqN = 2

type equalityCircuit struct {
	Xs   []frontend.Variable
	Vals []frontend.Variable
}

func (c *equalityCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(EqualityCircuit(api, c.Xs, c.Vals), 1)
	return nil
}

func TestPEquality(t *testing.T) {
	cases := []struct {
		xs, vals []int64
		pass     bool
	}{
		{[]int64{7, 42}, []int64{7, 42}, true},
		{[]int64{7, 42}, []int64{7, 43}, false},
		{[]int64{0, 0}, []int64{0, 0}, true},
	}
	for _, tc := range cases {
		if got := EqualityNative(bigs(tc.xs), bigs(tc.vals)); got != tc.pass {
			t.Fatalf("EqualityNative=%v want %v", got, tc.pass)
		}
		circuit := &equalityCircuit{Xs: make([]frontend.Variable, eqN), Vals: make([]frontend.Variable, eqN)}
		good := &equalityCircuit{Xs: vars(tc.xs), Vals: vars(tc.vals)}
		if tc.pass {
			checkPredicate(t, circuit, good, nil)
		} else {
			gpass := &equalityCircuit{Xs: vars(tc.xs), Vals: vars(tc.xs)}
			checkPredicate(t, circuit, gpass, good)
		}
	}
}

// ---- P_POLY ----

const polyDeg = 3 // coeffs c0..c2

type polyCircuit struct {
	A      frontend.Variable
	Coeffs []frontend.Variable
	B      frontend.Variable
}

func (c *polyCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(PolyCircuit(api, c.A, c.Coeffs, c.B), 1)
	return nil
}

func TestPPoly(t *testing.T) {
	// p(a) = 1 + 2a + 3a^2
	coeffs := []int64{1, 2, 3}
	cases := []struct {
		a, b int64
		pass bool
	}{
		{5, 86, true},  // 1+10+75=86 >=86
		{5, 87, false}, // 86 < 87
		{0, 1, true},   // p(0)=1>=1
		{10, 321, true},
	}
	for _, tc := range cases {
		if got := PolyNative(n(tc.a), bigs(coeffs), n(tc.b)); got != tc.pass {
			t.Fatalf("PolyNative(%d)=%v want %v", tc.a, got, tc.pass)
		}
		circuit := &polyCircuit{Coeffs: make([]frontend.Variable, len(coeffs))}
		good := &polyCircuit{A: tc.a, Coeffs: vars(coeffs), B: tc.b}
		if tc.pass {
			checkPredicate(t, circuit, good, nil)
		} else {
			gpass := &polyCircuit{A: tc.a, Coeffs: vars(coeffs), B: 0}
			checkPredicate(t, circuit, gpass, good)
		}
	}
}

// ---- P_LOOKUP ----

const tblN = 4

type lookupCircuit struct {
	A     frontend.Variable
	Table []frontend.Variable
}

func (c *lookupCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(LookupCircuit(api, c.A, c.Table), 1)
	return nil
}

func TestPLookup(t *testing.T) {
	table := []int64{2, 9, 17, 100}
	cases := []struct {
		a    int64
		pass bool
	}{
		{9, true}, {2, true}, {100, true}, {8, false}, {0, false},
	}
	for _, tc := range cases {
		if got := LookupNative(n(tc.a), bigs(table)); got != tc.pass {
			t.Fatalf("LookupNative(%d)=%v want %v", tc.a, got, tc.pass)
		}
		circuit := &lookupCircuit{Table: make([]frontend.Variable, tblN)}
		good := &lookupCircuit{A: tc.a, Table: vars(table)}
		if tc.pass {
			checkPredicate(t, circuit, good, nil)
		} else {
			gpass := &lookupCircuit{A: table[0], Table: vars(table)}
			checkPredicate(t, circuit, gpass, good)
		}
	}
}

// ---- P_MEMBERSHIP ----

const memDepth = 6

type membershipCircuit struct {
	Leaf      frontend.Variable
	Siblings  []frontend.Variable
	IndexBits []frontend.Variable
	Root      frontend.Variable
}

func (c *membershipCircuit) Define(api frontend.API) error {
	ok, err := MembershipCircuit(api, c.Leaf, c.Siblings, c.IndexBits, c.Root)
	if err != nil {
		return err
	}
	api.AssertIsEqual(ok, 1)
	return nil
}

func frToBig(e fr.Element) *big.Int {
	var b big.Int
	e.BigInt(&b)
	return &b
}

func TestPMembership(t *testing.T) {
	assert := test.NewAssert(t)

	tr := merkle.NewTree(memDepth)
	var members []fr.Element
	for i := 0; i < 8; i++ {
		var v fr.Element
		v.SetUint64(uint64(100 + i))
		members = append(members, v)
		tr.Append(v)
	}
	root := tr.Root()

	// member -> pass
	idx := uint64(3)
	sibs, bits := tr.Prove(idx)
	sv := make([]frontend.Variable, memDepth)
	bv := make([]frontend.Variable, memDepth)
	for i := 0; i < memDepth; i++ {
		sv[i] = frToBig(sibs[i])
		if bits[i] {
			bv[i] = 1
		} else {
			bv[i] = 0
		}
	}
	good := &membershipCircuit{Leaf: frToBig(members[idx]), Siblings: sv, IndexBits: bv, Root: frToBig(root)}

	// non-member leaf with the same path -> wrong root -> reject
	bad := &membershipCircuit{Leaf: big.NewInt(999999), Siblings: sv, IndexBits: bv, Root: frToBig(root)}

	circuit := &membershipCircuit{Siblings: make([]frontend.Variable, memDepth), IndexBits: make([]frontend.Variable, memDepth)}
	assert.CheckCircuit(circuit,
		test.WithValidAssignment(good),
		test.WithInvalidAssignment(bad),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16))
}
