// Package commit implements the two ZeroCred commitments (manuscript
// Mint/Show/Update), reusing the poseidon module.
//
//	cm_s = Poseidon(DS_CMS, nym_u, a_s, k)
//	cm   = Poseidon(DS_CM,  cm_s, a_p, nym_v, r)
//
// A pseudonym nym = (nym_1, nym_2) is TWO Jubjub points = 4 field coordinates,
// absorbed as (P1.x, P1.y, P2.x, P2.y). When the verifier pseudonym is absent
// (Mint/Update) it is the NULL pseudonym = ((0,0),(0,0)) (4 zeros), so cm always
// has fixed arity 7+N_p 鈥?required so Show can recompute a minted cm.
package commit

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"
	circuitED "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"zerocred/ec"
	"zerocred/poseidon"
)

// Nym is a native pseudonym (two points).
type Nym struct {
	P1, P2 ec.Point
}

// NullNym is the absent-verifier pseudonym ((0,0),(0,0)).
func NullNym() Nym { return Nym{} } // ec.Point zero value is (0,0)

// CmSNative computes the inner commitment cm_s.
func CmSNative(nymU Nym, aS []fr.Element, k fr.Element) fr.Element {
	pre := make([]fr.Element, 0, 4+len(aS)+1)
	pre = append(pre, nymU.P1.X, nymU.P1.Y, nymU.P2.X, nymU.P2.Y)
	pre = append(pre, aS...)
	pre = append(pre, k)
	return poseidon.HashWithDomainNative(poseidon.DS_CMS, pre...)
}

// CmNative computes the outer commitment cm.
func CmNative(cmS fr.Element, aP []fr.Element, nymV Nym, r fr.Element) fr.Element {
	pre := make([]fr.Element, 0, 1+len(aP)+4+1)
	pre = append(pre, cmS)
	pre = append(pre, aP...)
	pre = append(pre, nymV.P1.X, nymV.P1.Y, nymV.P2.X, nymV.P2.Y, r)
	return poseidon.HashWithDomainNative(poseidon.DS_CM, pre...)
}

// CircuitNym is the in-circuit pseudonym (two points).
type CircuitNym struct {
	P1, P2 circuitED.Point
}

// NullCircuitNym returns the in-circuit NULL pseudonym ((0,0),(0,0)).
func NullCircuitNym() CircuitNym {
	return CircuitNym{
		P1: circuitED.Point{X: 0, Y: 0},
		P2: circuitED.Point{X: 0, Y: 0},
	}
}

// CmSCircuit computes cm_s in-circuit.
func CmSCircuit(api frontend.API, nymU CircuitNym, aS []frontend.Variable, k frontend.Variable) (frontend.Variable, error) {
	pre := make([]frontend.Variable, 0, 4+len(aS)+1)
	pre = append(pre, nymU.P1.X, nymU.P1.Y, nymU.P2.X, nymU.P2.Y)
	pre = append(pre, aS...)
	pre = append(pre, k)
	return poseidon.HashWithDomainCircuit(api, poseidon.DS_CMS, pre...)
}

// CmCircuit computes cm in-circuit.
func CmCircuit(api frontend.API, cmS frontend.Variable, aP []frontend.Variable, nymV CircuitNym, r frontend.Variable) (frontend.Variable, error) {
	pre := make([]frontend.Variable, 0, 1+len(aP)+4+1)
	pre = append(pre, cmS)
	pre = append(pre, aP...)
	pre = append(pre, nymV.P1.X, nymV.P1.Y, nymV.P2.X, nymV.P2.Y, r)
	return poseidon.HashWithDomainCircuit(api, poseidon.DS_CM, pre...)
}
