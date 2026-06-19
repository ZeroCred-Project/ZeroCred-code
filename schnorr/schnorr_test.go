package schnorr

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

const thetaLen = 2

type auditCircuit struct {
	RaX, RaY frontend.Variable
	N1X, N1Y frontend.Variable
	N2X, N2Y frontend.Variable
	Z        frontend.Variable
	Theta    []frontend.Variable
}

func (c *auditCircuit) Define(api frontend.API) error {
	cv, err := ec.NewCurve(api)
	if err != nil {
		return err
	}
	return AssertValid(
		api, cv,
		circuitED.Point{X: c.RaX, Y: c.RaY},
		circuitED.Point{X: c.N1X, Y: c.N1Y},
		circuitED.Point{X: c.N2X, Y: c.N2Y},
		c.Z, c.Theta,
	)
}

func bi(e interface{ BigInt(*big.Int) *big.Int }) *big.Int {
	var b big.Int
	e.BigInt(&b)
	return &b
}

func makeAudit(t *testing.T) (sig Sig, nymV1, nymV2 ec.Point, theta []fr.Element) {
	t.Helper()
	v, err := upk.KeyGen() // verifier keys: vsk, vpk_1, vpk_2 (vpk_2 = vsk路vpk_1)
	if err != nil {
		t.Fatal(err)
	}
	sv, err := rand.Int(rand.Reader, ec.Order())
	if err != nil {
		t.Fatal(err)
	}
	nymV1 = ec.ScalarMulNative(v.UPK1, sv)
	nymV2 = ec.ScalarMulNative(v.UPK2, sv)
	theta = make([]fr.Element, thetaLen)
	for i := range theta {
		theta[i].SetRandom()
	}
	sig, err = Sign(v.USK, nymV1, nymV2, theta)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyNative(sig, nymV1, nymV2, theta) {
		t.Fatal("native verify failed for honest signature")
	}
	return sig, nymV1, nymV2, theta
}

func thetaVars(theta []fr.Element) []frontend.Variable {
	out := make([]frontend.Variable, len(theta))
	for i := range theta {
		out[i] = bi(&theta[i])
	}
	return out
}

func assign(sig Sig, n1, n2 ec.Point, theta []fr.Element, z *big.Int) *auditCircuit {
	return &auditCircuit{
		RaX: bi(&sig.R.X), RaY: bi(&sig.R.Y),
		N1X: bi(&n1.X), N1Y: bi(&n1.Y),
		N2X: bi(&n2.X), N2Y: bi(&n2.Y),
		Z:     z,
		Theta: thetaVars(theta),
	}
}

// TestSchnorrAudit: honest signature verifies in-circuit; a forged z_a is rejected.
func TestSchnorrAudit(t *testing.T) {
	assert := test.NewAssert(t)
	for i := 0; i < 3; i++ {
		sig, n1, n2, theta := makeAudit(t)

		good := assign(sig, n1, n2, theta, sig.Z)
		forgedZ := new(big.Int).Add(sig.Z, big.NewInt(1))
		bad := assign(sig, n1, n2, theta, forgedZ)

		circuit := &auditCircuit{Theta: make([]frontend.Variable, thetaLen)}
		assert.CheckCircuit(
			circuit,
			test.WithValidAssignment(good),
			test.WithInvalidAssignment(bad),
			test.WithCurves(ecc.BLS12_381),
			test.WithBackends(backend.GROTH16),
		)
	}
}

// TestWrongThetaRejected: changing 胃_a changes the challenge, so the same
// signature no longer verifies (binds the policy block into the authorization).
func TestWrongThetaRejected(t *testing.T) {
	assert := test.NewAssert(t)
	sig, n1, n2, theta := makeAudit(t)

	tampered := make([]fr.Element, len(theta))
	copy(tampered, theta)
	tampered[0].Add(&tampered[0], new(fr.Element).SetUint64(1))

	bad := assign(sig, n1, n2, tampered, sig.Z)
	circuit := &auditCircuit{Theta: make([]frontend.Variable, thetaLen)}
	assert.CheckCircuit(
		circuit,
		test.WithInvalidAssignment(bad),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16),
	)
}
