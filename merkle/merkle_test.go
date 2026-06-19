package merkle

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
)

const testDepth = 8

// membershipCircuit recomputes the root from (Leaf, path) and asserts it equals
// the public Root.
type membershipCircuit struct {
	Leaf      frontend.Variable
	Siblings  []frontend.Variable
	IndexBits []frontend.Variable
	Root      frontend.Variable `gnark:",public"`
}

func (c *membershipCircuit) Define(api frontend.API) error {
	got, err := CalcRootCircuit(api, c.Leaf, c.Siblings, c.IndexBits)
	if err != nil {
		return err
	}
	api.AssertIsEqual(got, c.Root)
	return nil
}

func toBig(e fr.Element) *big.Int {
	var b big.Int
	e.BigInt(&b)
	return &b
}

func bitsToVars(bits []bool) []frontend.Variable {
	out := make([]frontend.Variable, len(bits))
	for i, b := range bits {
		if b {
			out[i] = 1
		} else {
			out[i] = 0
		}
	}
	return out
}

func sibsToVars(sibs []fr.Element) []frontend.Variable {
	out := make([]frontend.Variable, len(sibs))
	for i := range sibs {
		out[i] = toBig(sibs[i])
	}
	return out
}

// TestMerkleMembership: build a tree, prove a leaf, confirm the in-circuit root
// equals the native tree root; a corrupted sibling must fail.
func TestMerkleMembership(t *testing.T) {
	assert := test.NewAssert(t)

	tr := NewTree(testDepth)
	var leaves []fr.Element
	for i := 0; i < 10; i++ {
		var v fr.Element
		v.SetRandom()
		leaves = append(leaves, v)
		tr.Append(v)
	}
	root := tr.Root()

	for _, idx := range []uint64{0, 1, 5, 9} {
		sibs, bits := tr.Prove(idx)

		// sanity: native fold matches the stored root
		if got := CalcRootNative(leaves[idx], sibs, bits); !got.Equal(&root) {
			t.Fatalf("native root mismatch at idx %d", idx)
		}

		circuit := &membershipCircuit{
			Siblings:  make([]frontend.Variable, testDepth),
			IndexBits: make([]frontend.Variable, testDepth),
		}
		good := &membershipCircuit{
			Leaf:      toBig(leaves[idx]),
			Siblings:  sibsToVars(sibs),
			IndexBits: bitsToVars(bits),
			Root:      toBig(root),
		}
		// corrupt one sibling -> wrong root
		badSibs := sibsToVars(sibs)
		badSibs[0] = new(big.Int).Add(toBig(sibs[0]), big.NewInt(1))
		bad := &membershipCircuit{
			Leaf:      toBig(leaves[idx]),
			Siblings:  badSibs,
			IndexBits: bitsToVars(bits),
			Root:      toBig(root),
		}

		assert.CheckCircuit(
			circuit,
			test.WithValidAssignment(good),
			test.WithInvalidAssignment(bad),
			test.WithCurves(ecc.BLS12_381),
			test.WithBackends(backend.GROTH16),
		)
	}
}
