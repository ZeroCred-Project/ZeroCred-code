package upk

import (
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/frontend"
	circuitED "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/test"
	"zerocred/ec"
)

// upkCircuit checks key ownership (upk_2 = usk鈯檜pk_1) and pseudonym derivation
// (nym_i = s鈯檜pk_i) against the native pseudonym (public NymU*).
type upkCircuit struct {
	USK    frontend.Variable
	UPK1X  frontend.Variable
	UPK1Y  frontend.Variable
	UPK2X  frontend.Variable
	UPK2Y  frontend.Variable
	S      frontend.Variable
	NymU1X frontend.Variable `gnark:",public"`
	NymU1Y frontend.Variable `gnark:",public"`
	NymU2X frontend.Variable `gnark:",public"`
	NymU2Y frontend.Variable `gnark:",public"`
}

func (c *upkCircuit) Define(api frontend.API) error {
	cv, err := ec.NewCurve(api)
	if err != nil {
		return err
	}
	upk1 := circuitED.Point{X: c.UPK1X, Y: c.UPK1Y}
	upk2 := circuitED.Point{X: c.UPK2X, Y: c.UPK2Y}
	AssertKeyOwnership(api, cv, c.USK, upk1, upk2)
	n1, n2 := Nym(cv, upk1, upk2, c.S)
	api.AssertIsEqual(n1.X, c.NymU1X)
	api.AssertIsEqual(n1.Y, c.NymU1Y)
	api.AssertIsEqual(n2.X, c.NymU2X)
	api.AssertIsEqual(n2.Y, c.NymU2Y)
	return nil
}

func bi(e interface{ BigInt(*big.Int) *big.Int }) *big.Int {
	var b big.Int
	e.BigInt(&b)
	return &b
}

func assignment(t *testing.T) *upkCircuit {
	t.Helper()
	k, err := KeyGen()
	if err != nil {
		t.Fatal(err)
	}
	s, err := rand.Int(rand.Reader, ec.Order())
	if err != nil {
		t.Fatal(err)
	}
	n1, n2 := NymNative(k.UPK1, k.UPK2, s)
	return &upkCircuit{
		USK:   k.USK,
		UPK1X: bi(&k.UPK1.X), UPK1Y: bi(&k.UPK1.Y),
		UPK2X: bi(&k.UPK2.X), UPK2Y: bi(&k.UPK2.Y),
		S:      s,
		NymU1X: bi(&n1.X), NymU1Y: bi(&n1.Y),
		NymU2X: bi(&n2.X), NymU2Y: bi(&n2.Y),
	}
}

// TestUPKConsistency: valid witness proves key ownership + correct pseudonym.
func TestUPKConsistency(t *testing.T) {
	assert := test.NewAssert(t)
	for i := 0; i < 4; i++ {
		good := assignment(t)
		assert.CheckCircuit(
			&upkCircuit{},
			test.WithValidAssignment(good),
			test.WithCurves(ecc.BLS12_381),
			test.WithBackends(backend.GROTH16),
		)
	}
}

// TestWrongUSKRejected: tampering usk breaks key ownership (upk_2 鈮?usk路upk_1).
func TestWrongUSKRejected(t *testing.T) {
	assert := test.NewAssert(t)
	bad := assignment(t)
	bad.USK = new(big.Int).Add(bad.USK.(*big.Int), big.NewInt(1))
	assert.CheckCircuit(
		&upkCircuit{},
		test.WithInvalidAssignment(bad),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16),
	)
}

// TestWrongSRejected: tampering s makes the in-circuit pseudonym disagree with
// the published nym (this is what binds s to nym and makes the nullifier sound).
func TestWrongSRejected(t *testing.T) {
	assert := test.NewAssert(t)
	bad := assignment(t)
	bad.S = new(big.Int).Add(bad.S.(*big.Int), big.NewInt(1))
	assert.CheckCircuit(
		&upkCircuit{},
		test.WithInvalidAssignment(bad),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16),
	)
}
