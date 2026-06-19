package ec

import (
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/frontend"
	circuitED "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/test"
)

// scalarMulCircuit asserts in-circuit [S]P equals the native result (QX, QY).
type scalarMulCircuit struct {
	PX frontend.Variable
	PY frontend.Variable
	S  frontend.Variable
	QX frontend.Variable `gnark:",public"`
	QY frontend.Variable `gnark:",public"`
}

func (c *scalarMulCircuit) Define(api frontend.API) error {
	cv, err := NewCurve(api)
	if err != nil {
		return err
	}
	q := cv.ScalarMul(circuitED.Point{X: c.PX, Y: c.PY}, c.S)
	api.AssertIsEqual(q.X, c.QX)
	api.AssertIsEqual(q.Y, c.QY)
	return nil
}

func randScalar(t *testing.T) *big.Int {
	t.Helper()
	s, err := rand.Int(rand.Reader, Order())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func coord(e interface{ BigInt(*big.Int) *big.Int }) *big.Int {
	var b big.Int
	e.BigInt(&b)
	return &b
}

// TestScalarMulConsistency checks circuit [s]P == native s路P for random
// subgroup points P=[s0]G and random scalars s.
func TestScalarMulConsistency(t *testing.T) {
	assert := test.NewAssert(t)

	for i := 0; i < 5; i++ {
		P := ScalarMulBaseNative(randScalar(t)) // guaranteed on-curve & in subgroup
		s := randScalar(t)
		Q := ScalarMulNative(P, s)

		good := &scalarMulCircuit{
			PX: coord(&P.X), PY: coord(&P.Y),
			S:  s,
			QX: coord(&Q.X), QY: coord(&Q.Y),
		}
		bad := &scalarMulCircuit{
			PX: coord(&P.X), PY: coord(&P.Y),
			S:  s,
			QX: coord(&Q.X),
			QY: new(big.Int).Add(coord(&Q.Y), big.NewInt(1)),
		}
		assert.CheckCircuit(
			&scalarMulCircuit{},
			test.WithValidAssignment(good),
			test.WithInvalidAssignment(bad),
			test.WithCurves(ecc.BLS12_381),
			test.WithBackends(backend.GROTH16),
		)
	}
}

// TestScalarMulBaseMatches confirms [s]G via the curve handle equals the native
// base scalar mul (sanity for the generator used throughout ZeroCred).
func TestScalarMulBaseMatches(t *testing.T) {
	assert := test.NewAssert(t)
	s := randScalar(t)
	Q := ScalarMulBaseNative(s)
	B := Base()
	good := &scalarMulCircuit{
		PX: coord(&B.X), PY: coord(&B.Y),
		S:  s,
		QX: coord(&Q.X), QY: coord(&Q.Y),
	}
	assert.CheckCircuit(
		&scalarMulCircuit{},
		test.WithValidAssignment(good),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16),
	)
}
