package circuits

import (
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"zerocred/merkle"
	"zerocred/policy"
)

const memD = 4 // membership-set tree depth (independent of CDL/ADL depth)

func fmtMs(d time.Duration) string {
	if d >= time.Second {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	return fmt.Sprintf("%.2fms", float64(d.Microseconds())/1000.0)
}

func b(v int64) *big.Int { return big.NewInt(v) }

// ---- f_p cases (plugged into the real Show circuit) ----

type fpCase struct {
	name  string
	fp    policy.FP
	setup func(aS, aP []fr.Element) (theta, aux []*big.Int)
}

func fpCases() []fpCase {
	return []fpCase{
		{"P_THRESHOLD", policy.Threshold{J: 0}, func(aS, aP []fr.Element) ([]*big.Int, []*big.Int) {
			aS[0].SetUint64(30)
			return []*big.Int{b(18)}, nil
		}},
		{"P_RANGE", policy.Range{J: 0}, func(aS, aP []fr.Element) ([]*big.Int, []*big.Int) {
			aS[0].SetUint64(50)
			return []*big.Int{b(18), b(65)}, nil
		}},
		{"P_LINEAR", policy.Linear{}, func(aS, aP []fr.Element) ([]*big.Int, []*big.Int) {
			aS[0].SetUint64(100)
			theta := make([]*big.Int, showNS+showNP+1)
			for i := range theta {
				theta[i] = b(0)
			}
			theta[0] = b(1)              // coeff on aS[0]
			theta[showNS+showNP] = b(50) // bound: 100 >= 50
			return theta, nil
		}},
		{"P_EQUALITY", policy.Equality{Idxs: []int{0, 1}}, func(aS, aP []fr.Element) ([]*big.Int, []*big.Int) {
			aS[0].SetUint64(7)
			aS[1].SetUint64(42)
			return []*big.Int{b(7), b(42)}, nil
		}},
		{"P_POLY", policy.Poly{J: 0, Deg: 2}, func(aS, aP []fr.Element) ([]*big.Int, []*big.Int) {
			aS[0].SetUint64(5)
			return []*big.Int{b(1), b(2), b(3), b(86)}, nil // 1+10+75=86 >= 86
		}},
		{"P_MEMBERSHIP", policy.Membership{J: 0, Depth: memD}, func(aS, aP []fr.Element) ([]*big.Int, []*big.Int) {
			aS[0].SetUint64(7)
			tr := merkle.NewTree(memD)
			for _, x := range []uint64{7, 11, 13, 17} {
				var e fr.Element
				e.SetUint64(x)
				tr.Append(e)
			}
			root := tr.Root()
			sibs, bits := tr.Prove(0) // value 7 at index 0
			aux := make([]*big.Int, 2*memD)
			for i := 0; i < memD; i++ {
				aux[i] = bi(&sibs[i])
				if bits[i] {
					aux[memD+i] = b(1)
				} else {
					aux[memD+i] = b(0)
				}
			}
			return []*big.Int{bi(&root)}, aux
		}},
		{"P_LOOKUP", policy.Lookup{J: 0, M: 4}, func(aS, aP []fr.Element) ([]*big.Int, []*big.Int) {
			aS[0].SetUint64(9)
			return []*big.Int{b(2), b(9), b(17), b(100)}, nil
		}},
	}
}

func TestAllFP(t *testing.T) {
	type row struct {
		name   string
		cons   int
		prove  time.Duration
		verify time.Duration
	}
	var rows []row
	for _, tc := range fpCases() {
		aS := randAttrs(showNS)
		aP := randAttrs(showNP)
		theta, aux := tc.setup(aS, aP)

		if got, want := len(theta), tc.fp.NTheta(showNS, showNP); got != want {
			t.Fatalf("%s: theta len %d != NTheta %d", tc.name, got, want)
		}
		if got, want := len(aux), tc.fp.NAux(showNS, showNP); got != want {
			t.Fatalf("%s: aux len %d != NAux %d", tc.name, got, want)
		}
		if !tc.fp.EvalNative(toBigs(aS), toBigs(aP), theta, aux) {
			t.Fatalf("%s: native predicate is false for the chosen passing inputs", tc.name)
		}

		asg := coreShow(t, tc.fp, aS, aP, theta, aux)
		ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, NewShowCircuit(showNS, showNP, showDepth, tc.fp))
		if err != nil {
			t.Fatalf("%s compile: %v", tc.name, err)
		}
		prove, verify := timeProve(t, tc.name, ccs, asg)
		rows = append(rows, row{tc.name, ccs.GetNbConstraints(), prove, verify})
	}

	out := fmt.Sprintf("\n=== R_Show with each f_p (N_s=%d, N_p=%d, depth=%d) ===\n", showNS, showNP, showDepth)
	out += fmt.Sprintf("%-14s | %-11s | %-9s | %s\n", "f_p module", "constraints", "prove", "verify")
	out += "---------------+-------------+-----------+----------\n"
	for _, r := range rows {
		out += fmt.Sprintf("%-14s | %11d | %9s | %s\n", r.name, r.cons, fmtMs(r.prove), fmtMs(r.verify))
	}
	t.Log(out)
}

// timeProve runs a real Groth16 Setup/Prove/Verify and returns prove/verify
// wall-clock (also asserting the honest proof verifies).
func timeProve(t *testing.T, name string, ccs constraint.ConstraintSystem, asg frontend.Circuit) (prove, verify time.Duration) {
	t.Helper()
	w, err := frontend.NewWitness(asg, ecc.BLS12_381.ScalarField())
	if err != nil {
		t.Fatalf("%s witness: %v", name, err)
	}
	pubw, err := w.Public()
	if err != nil {
		t.Fatalf("%s public witness: %v", name, err)
	}
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		t.Fatalf("%s setup: %v", name, err)
	}
	const iters = 50 // average to suppress single-shot timing noise
	var proof groth16.Proof
	var tp time.Duration
	for i := 0; i < iters; i++ {
		start := time.Now()
		proof, err = groth16.Prove(ccs, pk, w)
		tp += time.Since(start)
		if err != nil {
			t.Fatalf("%s prove: %v", name, err)
		}
	}
	var tv time.Duration
	for i := 0; i < iters; i++ {
		start := time.Now()
		if err := groth16.Verify(proof, vk, pubw); err != nil {
			t.Fatalf("%s verify: %v", name, err)
		}
		tv += time.Since(start)
	}
	return tp / iters, tv / iters
}

// ---- f_a cases (plugged into the real Update circuit) ----

type faCase struct {
	name  string
	fa    policy.FA
	setup func(aSp, aPp []fr.Element) (theta, aux []*big.Int)
}

func faCases() []faCase {
	return []faCase{
		{"A_ADD", policy.Add{J: 0}, func(aSp, aPp []fr.Element) ([]*big.Int, []*big.Int) {
			aSp[0].SetUint64(30)
			return []*big.Int{b(100)}, nil
		}},
		{"A_AFFINE", policy.Affine{J: 0}, func(aSp, aPp []fr.Element) ([]*big.Int, []*big.Int) {
			aSp[0].SetUint64(10)
			return []*big.Int{b(3), b(7)}, nil
		}},
		{"A_LINMAP", policy.LinMap{}, func(aSp, aPp []fr.Element) ([]*big.Int, []*big.Int) {
			theta := make([]*big.Int, updNS*updNS+updNS)
			for i := range theta {
				theta[i] = b(0)
			}
			for i := 0; i < updNS; i++ {
				theta[i*updNS+i] = b(1) // identity matrix, v = 0
			}
			return theta, nil
		}},
		{"A_RESET", policy.Reset{J: 0}, func(aSp, aPp []fr.Element) ([]*big.Int, []*big.Int) {
			return []*big.Int{b(5)}, nil
		}},
		{"A_MUL", policy.Mul{J: 0}, func(aSp, aPp []fr.Element) ([]*big.Int, []*big.Int) {
			aSp[0].SetUint64(6)
			return []*big.Int{b(7)}, nil
		}},
		{"A_PIECEWISE", policy.Piecewise{J: 0}, func(aSp, aPp []fr.Element) ([]*big.Int, []*big.Int) {
			aSp[0].SetUint64(5)
			return []*big.Int{b(10), b(1), b(99)}, nil
		}},
		{"A_HASHCHAIN", policy.HashChain{J: 0}, func(aSp, aPp []fr.Element) ([]*big.Int, []*big.Int) {
			return nil, nil
		}},
	}
}

func TestAllFA(t *testing.T) {
	type row struct {
		name   string
		cons   int
		prove  time.Duration
		verify time.Duration
	}
	var rows []row
	for _, tc := range faCases() {
		aSp := randAttrs(updNS)
		aPp := randAttrs(updNP)
		theta, aux := tc.setup(aSp, aPp)

		if got, want := len(theta), tc.fa.NTheta(updNS, updNP); got != want {
			t.Fatalf("%s: theta len %d != NTheta %d", tc.name, got, want)
		}
		if got, want := len(aux), tc.fa.NAux(updNS, updNP); got != want {
			t.Fatalf("%s: aux len %d != NAux %d", tc.name, got, want)
		}

		asg := coreUpdate(t, tc.fa, aSp, aPp, theta, aux)
		ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, NewUpdateCircuit(updNS, updNP, updDepth, tc.fa))
		if err != nil {
			t.Fatalf("%s compile: %v", tc.name, err)
		}
		prove, verify := timeProve(t, tc.name, ccs, asg)
		rows = append(rows, row{tc.name, ccs.GetNbConstraints(), prove, verify})
	}

	out := fmt.Sprintf("\n=== R_Update with each f_a (N_s=%d, N_p=%d, depth=%d) ===\n", updNS, updNP, updDepth)
	out += fmt.Sprintf("%-14s | %-11s | %-9s | %s\n", "f_a module", "constraints", "prove", "verify")
	out += "---------------+-------------+-----------+----------\n"
	for _, r := range rows {
		out += fmt.Sprintf("%-14s | %11d | %9s | %s\n", r.name, r.cons, fmtMs(r.prove), fmtMs(r.verify))
	}
	t.Log(out)
}
