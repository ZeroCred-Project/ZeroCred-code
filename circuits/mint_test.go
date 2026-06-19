package circuits

import (
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/test"
	"zerocred/commit"
	"zerocred/ec"
	"zerocred/upk"
)

const mintNS = 8

func bi(e interface{ BigInt(*big.Int) *big.Int }) *big.Int {
	var b big.Int
	e.BigInt(&b)
	return &b
}

func randAttrs(n int) []fr.Element {
	a := make([]fr.Element, n)
	for i := range a {
		var u [8]byte
		rand.Read(u[:])
		a[i].SetUint64(uint64(u[0])<<24 | uint64(u[1])<<16 | uint64(u[2])<<8 | uint64(u[3]))
	}
	return a
}

func attrVars(a []fr.Element) []frontend.Variable {
	v := make([]frontend.Variable, len(a))
	for i := range a {
		v[i] = bi(&a[i])
	}
	return v
}

// mintWitness builds a valid (keys, secret, attrs) and the resulting assignment.
func mintWitness(t *testing.T) *MintCircuit {
	t.Helper()
	k, err := upk.KeyGen()
	if err != nil {
		t.Fatal(err)
	}
	su, err := rand.Int(rand.Reader, ec.Order())
	if err != nil {
		t.Fatal(err)
	}
	n1, n2 := upk.NymNative(k.UPK1, k.UPK2, su)
	aS := randAttrs(mintNS)
	var kk fr.Element
	kk.SetRandom()
	cmS := commit.CmSNative(commit.Nym{P1: n1, P2: n2}, aS, kk)

	return &MintCircuit{
		NymU1X: bi(&n1.X), NymU1Y: bi(&n1.Y),
		NymU2X: bi(&n2.X), NymU2Y: bi(&n2.Y),
		CmS:   bi(&cmS),
		USK:   k.USK,
		UPK1X: bi(&k.UPK1.X), UPK1Y: bi(&k.UPK1.Y),
		UPK2X: bi(&k.UPK2.X), UPK2Y: bi(&k.UPK2.Y),
		SU: su,
		AS: attrVars(aS),
		K:  bi(&kk),
	}
}

func TestMintValid(t *testing.T) {
	assert := test.NewAssert(t)
	good := mintWitness(t)

	// tamper cm_s
	badCmS := *good
	badCmS.CmS = new(big.Int).Add(good.CmS.(*big.Int), big.NewInt(1))

	// tamper claimed nym_u (breaks pseudonym binding + cm_s)
	badNym := *good
	badNym.NymU1X = new(big.Int).Add(good.NymU1X.(*big.Int), big.NewInt(1))

	// tamper usk (breaks key ownership)
	badUsk := *good
	badUsk.USK = new(big.Int).Add(good.USK.(*big.Int), big.NewInt(1))

	assert.CheckCircuit(
		NewMintCircuit(mintNS),
		test.WithValidAssignment(good),
		test.WithInvalidAssignment(&badCmS),
		test.WithInvalidAssignment(&badNym),
		test.WithInvalidAssignment(&badUsk),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16),
	)
}

func TestMintConstraints(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, NewMintCircuit(mintNS))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("R_Mint (N_s=%d): %d constraints", mintNS, ccs.GetNbConstraints())
}
