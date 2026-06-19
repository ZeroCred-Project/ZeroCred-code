package nullifier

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

func bi(e interface{ BigInt(*big.Int) *big.Int }) *big.Int {
	var b big.Int
	e.BigInt(&b)
	return &b
}

func cPoint(p ec.Point) circuitED.Point {
	return circuitED.Point{X: bi(&p.X), Y: bi(&p.Y)}
}

func randFr() fr.Element {
	var e fr.Element
	e.SetRandom()
	return e
}

// ---- sn ----

type snCircuit struct {
	U1X, U1Y, U2X, U2Y frontend.Variable
	SU                 frontend.Variable
	Expected           frontend.Variable `gnark:",public"`
}

func (c *snCircuit) Define(api frontend.API) error {
	got, err := SnCircuit(api,
		circuitED.Point{X: c.U1X, Y: c.U1Y},
		circuitED.Point{X: c.U2X, Y: c.U2Y},
		c.SU)
	if err != nil {
		return err
	}
	api.AssertIsEqual(got, c.Expected)
	return nil
}

func TestSnConsistency(t *testing.T) {
	assert := test.NewAssert(t)
	for i := 0; i < 3; i++ {
		k, err := upk.KeyGen()
		if err != nil {
			t.Fatal(err)
		}
		sU := randFr()
		exp := SnNative(k.UPK1, k.UPK2, sU)

		good := &snCircuit{
			U1X: bi(&k.UPK1.X), U1Y: bi(&k.UPK1.Y),
			U2X: bi(&k.UPK2.X), U2Y: bi(&k.UPK2.Y),
			SU: bi(&sU), Expected: bi(&exp),
		}
		bad := &snCircuit{
			U1X: bi(&k.UPK1.X), U1Y: bi(&k.UPK1.Y),
			U2X: bi(&k.UPK2.X), U2Y: bi(&k.UPK2.Y),
			SU: bi(&sU), Expected: new(big.Int).Add(bi(&exp), big.NewInt(1)),
		}
		assert.CheckCircuit(&snCircuit{},
			test.WithValidAssignment(good),
			test.WithInvalidAssignment(bad),
			test.WithCurves(ecc.BLS12_381),
			test.WithBackends(backend.GROTH16))
	}
}

// TestSnBinding: sn must depend on BOTH upk and s_u 鈥?changing either changes sn.
func TestSnBinding(t *testing.T) {
	k1, _ := upk.KeyGen()
	k2, _ := upk.KeyGen()
	sA := randFr()
	sB := randFr()

	base := SnNative(k1.UPK1, k1.UPK2, sA)
	diffKey := SnNative(k2.UPK1, k2.UPK2, sA)
	diffSecret := SnNative(k1.UPK1, k1.UPK2, sB)

	if base.Equal(&diffKey) {
		t.Fatal("sn did not change when upk changed")
	}
	if base.Equal(&diffSecret) {
		t.Fatal("sn did not change when s_u changed")
	}
}

// ---- hd ----

type hdCircuit struct {
	V1X, V1Y, V2X, V2Y frontend.Variable
	SV                 frontend.Variable
	Expected           frontend.Variable `gnark:",public"`
}

func (c *hdCircuit) Define(api frontend.API) error {
	got, err := HdCircuit(api,
		circuitED.Point{X: c.V1X, Y: c.V1Y},
		circuitED.Point{X: c.V2X, Y: c.V2Y},
		c.SV)
	if err != nil {
		return err
	}
	api.AssertIsEqual(got, c.Expected)
	return nil
}

func TestHdConsistency(t *testing.T) {
	assert := test.NewAssert(t)
	k, err := upk.KeyGen()
	if err != nil {
		t.Fatal(err)
	}
	sV := randFr()
	exp := HdNative(k.UPK1, k.UPK2, sV)

	good := &hdCircuit{
		V1X: bi(&k.UPK1.X), V1Y: bi(&k.UPK1.Y),
		V2X: bi(&k.UPK2.X), V2Y: bi(&k.UPK2.Y),
		SV: bi(&sV), Expected: bi(&exp),
	}
	bad := &hdCircuit{
		V1X: bi(&k.UPK1.X), V1Y: bi(&k.UPK1.Y),
		V2X: bi(&k.UPK2.X), V2Y: bi(&k.UPK2.Y),
		SV: bi(&sV), Expected: new(big.Int).Add(bi(&exp), big.NewInt(1)),
	}
	assert.CheckCircuit(&hdCircuit{},
		test.WithValidAssignment(good),
		test.WithInvalidAssignment(bad),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16))
}

// ---- 未_leaf ----

type adlCircuit struct {
	RaX, RaY frontend.Variable
	ZA       frontend.Variable
	Expected frontend.Variable `gnark:",public"`
}

func (c *adlCircuit) Define(api frontend.API) error {
	got, err := AdlLeafCircuit(api, circuitED.Point{X: c.RaX, Y: c.RaY}, c.ZA)
	if err != nil {
		return err
	}
	api.AssertIsEqual(got, c.Expected)
	return nil
}

func TestAdlLeafConsistency(t *testing.T) {
	assert := test.NewAssert(t)
	s, _ := rand.Int(rand.Reader, ec.Order())
	Ra := ec.ScalarMulBaseNative(s)
	zA := randFr()
	exp := AdlLeafNative(Ra, zA)

	good := &adlCircuit{RaX: bi(&Ra.X), RaY: bi(&Ra.Y), ZA: bi(&zA), Expected: bi(&exp)}
	bad := &adlCircuit{RaX: bi(&Ra.X), RaY: bi(&Ra.Y), ZA: bi(&zA),
		Expected: new(big.Int).Add(bi(&exp), big.NewInt(1))}
	assert.CheckCircuit(&adlCircuit{},
		test.WithValidAssignment(good),
		test.WithInvalidAssignment(bad),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16))
}

// TestNullifierDomainSeparation: sn and hd over identical (key, secret) inputs
// must differ (distinct domain tags).
func TestNullifierDomainSeparation(t *testing.T) {
	k, _ := upk.KeyGen()
	s := randFr()
	sn := SnNative(k.UPK1, k.UPK2, s)
	hd := HdNative(k.UPK1, k.UPK2, s)
	if sn.Equal(&hd) {
		t.Fatal("sn and hd collided despite distinct domain tags")
	}
}
