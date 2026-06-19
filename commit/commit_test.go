package commit

import (
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/frontend"
	circuitED "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/test"
	"zerocred/ec"
	"zerocred/upk"
)

const (
	nS = 3
	nP = 2
)

func bi(e interface{ BigInt(*big.Int) *big.Int }) *big.Int {
	var b big.Int
	e.BigInt(&b)
	return &b
}

func randNym(t *testing.T) Nym {
	t.Helper()
	k, err := upk.KeyGen()
	if err != nil {
		t.Fatal(err)
	}
	s, err := rand.Int(rand.Reader, ec.Order())
	if err != nil {
		t.Fatal(err)
	}
	p1, p2 := upk.NymNative(k.UPK1, k.UPK2, s)
	return Nym{P1: p1, P2: p2}
}

func randVec(n int) []fr.Element {
	v := make([]fr.Element, n)
	for i := range v {
		v[i].SetRandom()
	}
	return v
}

func vars(v []fr.Element) []frontend.Variable {
	out := make([]frontend.Variable, len(v))
	for i := range v {
		out[i] = bi(&v[i])
	}
	return out
}

func cNym(n Nym) CircuitNym {
	return CircuitNym{
		P1: circuitED.Point{X: bi(&n.P1.X), Y: bi(&n.P1.Y)},
		P2: circuitED.Point{X: bi(&n.P2.X), Y: bi(&n.P2.Y)},
	}
}

// ---- cm_s circuit ----

type cmsCircuit struct {
	NymU     CircuitNym
	AS       []frontend.Variable
	K        frontend.Variable
	Expected frontend.Variable `gnark:",public"`
}

func (c *cmsCircuit) Define(api frontend.API) error {
	got, err := CmSCircuit(api, c.NymU, c.AS, c.K)
	if err != nil {
		return err
	}
	api.AssertIsEqual(got, c.Expected)
	return nil
}

func TestCmSConsistency(t *testing.T) {
	assert := test.NewAssert(t)
	for i := 0; i < 3; i++ {
		nym := randNym(t)
		aS := randVec(nS)
		var k fr.Element
		k.SetRandom()
		exp := CmSNative(nym, aS, k)

		good := &cmsCircuit{NymU: cNym(nym), AS: vars(aS), K: bi(&k), Expected: bi(&exp)}
		bad := &cmsCircuit{NymU: cNym(nym), AS: vars(aS), K: bi(&k),
			Expected: new(big.Int).Add(bi(&exp), big.NewInt(1))}

		assert.CheckCircuit(
			&cmsCircuit{AS: make([]frontend.Variable, nS)},
			test.WithValidAssignment(good),
			test.WithInvalidAssignment(bad),
			test.WithCurves(ecc.BLS12_381),
			test.WithBackends(backend.GROTH16),
		)
	}
}

// TestCmSBindsAttr: changing a private attribute must change cm_s.
func TestCmSBindsAttr(t *testing.T) {
	assert := test.NewAssert(t)
	nym := randNym(t)
	aS := randVec(nS)
	var k fr.Element
	k.SetRandom()
	exp := CmSNative(nym, aS, k) // expected for ORIGINAL aS

	tampered := make([]fr.Element, nS)
	copy(tampered, aS)
	tampered[0].Add(&tampered[0], new(fr.Element).SetUint64(1))

	// witness uses tampered aS but published expected is for the original -> must fail
	bad := &cmsCircuit{NymU: cNym(nym), AS: vars(tampered), K: bi(&k), Expected: bi(&exp)}
	assert.CheckCircuit(
		&cmsCircuit{AS: make([]frontend.Variable, nS)},
		test.WithInvalidAssignment(bad),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16),
	)
}

// ---- cm circuit ----

type cmCircuit struct {
	CmS      frontend.Variable
	AP       []frontend.Variable
	NymV     CircuitNym
	R        frontend.Variable
	Expected frontend.Variable `gnark:",public"`
}

func (c *cmCircuit) Define(api frontend.API) error {
	got, err := CmCircuit(api, c.CmS, c.AP, c.NymV, c.R)
	if err != nil {
		return err
	}
	api.AssertIsEqual(got, c.Expected)
	return nil
}

func runCm(t *testing.T, nymV Nym, cNymV CircuitNym) {
	t.Helper()
	assert := test.NewAssert(t)
	var cmS, r fr.Element
	cmS.SetRandom()
	r.SetRandom()
	aP := randVec(nP)
	exp := CmNative(cmS, aP, nymV, r)

	good := &cmCircuit{CmS: bi(&cmS), AP: vars(aP), NymV: cNymV, R: bi(&r), Expected: bi(&exp)}
	bad := &cmCircuit{CmS: bi(&cmS), AP: vars(aP), NymV: cNymV, R: bi(&r),
		Expected: new(big.Int).Add(bi(&exp), big.NewInt(1))}

	assert.CheckCircuit(
		&cmCircuit{AP: make([]frontend.Variable, nP)},
		test.WithValidAssignment(good),
		test.WithInvalidAssignment(bad),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16),
	)
}

// TestCmRealNym: cm with a present verifier pseudonym (Show case).
func TestCmRealNym(t *testing.T) {
	nymV := randNym(t)
	runCm(t, nymV, cNym(nymV))
}

// TestCmNullNym: cm with the NULL pseudonym (Mint/Update case) 鈥?native NullNym
// and circuit NullCircuitNym must hash identically (fixed arity 7+N_p).
func TestCmNullNym(t *testing.T) {
	runCm(t, NullNym(), NullCircuitNym())
}
