// Package nullifier implements the deterministic ZeroCred nullifiers / handles
// (manuscript Show/Update/AudVfy), reusing the poseidon module.
//
//	sn       = Poseidon(DS_SN,  upk, s_u)    // serial number (spend nullifier)
//	hd       = Poseidon(DS_HD,  vpk, s_v)    // audit handle (audit nullifier)
//	未_leaf   = Poseidon(DS_ADL, R_a, z_a)    // ADL leaf
//
// upk = (upk_1, upk_2) and vpk = (vpk_1, vpk_2) are each TWO Jubjub points = 4
// field coordinates, so sn and hd have arity 6. R_a is one point (2 coords), so
// 未_leaf has arity 4. Both sn and hd bind the full key pair AND the secret, so a
// credential cannot be re-spent under a re-randomized secret.
package nullifier

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"
	circuitED "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"zerocred/ec"
	"zerocred/poseidon"
)

// SnNative computes the serial number sn = Poseidon(DS_SN, upk_1, upk_2, s_u).
func SnNative(upk1, upk2 ec.Point, sU fr.Element) fr.Element {
	return poseidon.HashWithDomainNative(poseidon.DS_SN, upk1.X, upk1.Y, upk2.X, upk2.Y, sU)
}

// HdNative computes the audit handle hd = Poseidon(DS_HD, vpk_1, vpk_2, s_v).
func HdNative(vpk1, vpk2 ec.Point, sV fr.Element) fr.Element {
	return poseidon.HashWithDomainNative(poseidon.DS_HD, vpk1.X, vpk1.Y, vpk2.X, vpk2.Y, sV)
}

// AdlLeafNative computes the ADL leaf 未_leaf = Poseidon(DS_ADL, R_a, z_a).
func AdlLeafNative(Ra ec.Point, zA fr.Element) fr.Element {
	return poseidon.HashWithDomainNative(poseidon.DS_ADL, Ra.X, Ra.Y, zA)
}

// SnCircuit computes sn in-circuit.
func SnCircuit(api frontend.API, upk1, upk2 circuitED.Point, sU frontend.Variable) (frontend.Variable, error) {
	return poseidon.HashWithDomainCircuit(api, poseidon.DS_SN, upk1.X, upk1.Y, upk2.X, upk2.Y, sU)
}

// HdCircuit computes hd in-circuit.
func HdCircuit(api frontend.API, vpk1, vpk2 circuitED.Point, sV frontend.Variable) (frontend.Variable, error) {
	return poseidon.HashWithDomainCircuit(api, poseidon.DS_HD, vpk1.X, vpk1.Y, vpk2.X, vpk2.Y, sV)
}

// AdlLeafCircuit computes 未_leaf in-circuit.
func AdlLeafCircuit(api frontend.API, Ra circuitED.Point, zA frontend.Variable) (frontend.Variable, error) {
	return poseidon.HashWithDomainCircuit(api, poseidon.DS_ADL, Ra.X, Ra.Y, zA)
}
