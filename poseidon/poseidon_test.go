package poseidon

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
)

// hashCircuit asserts that the in-circuit Poseidon2 digest of Inputs equals the
// native digest (supplied as the public Expected). `ds` is a compile-time
// (unexported, non-witness) selector: 0 = plain, >0 = domain-separated.
type hashCircuit struct {
	Inputs   []frontend.Variable
	Expected frontend.Variable `gnark:",public"`
	ds       uint64
}

func (c *hashCircuit) Define(api frontend.API) error {
	var (
		out frontend.Variable
		err error
	)
	if c.ds == 0 {
		out, err = HashCircuit(api, c.Inputs...)
	} else {
		out, err = HashWithDomainCircuit(api, c.ds, c.Inputs...)
	}
	if err != nil {
		return err
	}
	api.AssertIsEqual(out, c.Expected)
	return nil
}

func toBig(e fr.Element) *big.Int {
	var b big.Int
	e.BigInt(&b)
	return &b
}

func runCase(t *testing.T, ds uint64, inputs []fr.Element, expected fr.Element) {
	t.Helper()
	assert := test.NewAssert(t)

	circuit := &hashCircuit{Inputs: make([]frontend.Variable, len(inputs)), ds: ds}

	good := &hashCircuit{Inputs: make([]frontend.Variable, len(inputs)), ds: ds}
	for i := range inputs {
		good.Inputs[i] = toBig(inputs[i])
	}
	good.Expected = toBig(expected)

	bad := &hashCircuit{Inputs: make([]frontend.Variable, len(inputs)), ds: ds}
	for i := range inputs {
		bad.Inputs[i] = toBig(inputs[i])
	}
	var wrong fr.Element
	wrong.Add(&expected, new(fr.Element).SetUint64(1))
	bad.Expected = toBig(wrong)

	assert.CheckCircuit(
		circuit,
		test.WithValidAssignment(good),
		test.WithInvalidAssignment(bad),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16),
	)
}

// TestPoseidonConsistency proves circuit_output == native_output across several
// arities, both plain and domain-separated.
func TestPoseidonConsistency(t *testing.T) {
	for _, n := range []int{1, 2, 3, 5, 8, 11} {
		inputs := make([]fr.Element, n)
		for i := range inputs {
			inputs[i].SetRandom()
		}
		runCase(t, 0, inputs, HashNative(inputs...))
		runCase(t, DS_CMS, inputs, HashWithDomainNative(DS_CMS, inputs...))
	}
}

// TestDomainSeparation confirms different DS tags give different digests for the
// same inputs (so e.g. sn / hd / ADL-leaf at the same arity cannot collide).
func TestDomainSeparation(t *testing.T) {
	in := []fr.Element{*new(fr.Element).SetUint64(42), *new(fr.Element).SetUint64(7)}
	hSN := HashWithDomainNative(DS_SN, in...)
	hHD := HashWithDomainNative(DS_HD, in...)
	hADL := HashWithDomainNative(DS_ADL, in...)
	if hSN.Equal(&hHD) || hSN.Equal(&hADL) || hHD.Equal(&hADL) {
		t.Fatalf("domain separation failed: sn=%s hd=%s adl=%s", hSN.String(), hHD.String(), hADL.String())
	}
}
