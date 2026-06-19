// Package poseidon is the ZeroCred Poseidon2 wrapper.
//
// It does NOT reimplement Poseidon2. It reuses:
//   - circuit:  github.com/consensys/gnark/std/hash/poseidon2  (Merkle-Damgard)
//   - native:   github.com/consensys/gnark-crypto/ecc/bls12-381/fr/poseidon2
//
// Both sides use the identical default parameters (width 2, 6 full + 50 partial
// rounds, BLS12-381). The only thing this package adds is the application
// convention: domain-separation tags and a fixed input order, so that native
// and in-circuit hashing of the same field elements yield the same digest.
//
// Consistency rule (must hold for native==circuit):
//   - native: write each fr.Element as its 32-byte big-endian form (one MD
//     block per element), in order.
//   - circuit: hsh.Write(v1, v2, ...) (one block per variable), same order.
//   - the DS tag is prepended as the first field-element block on both sides.
package poseidon

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	cposeidon2 "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/poseidon2"
	"github.com/consensys/gnark/frontend"
	gposeidon2 "github.com/consensys/gnark/std/hash/poseidon2"
)

// Domain-separation tags. Distinct small constants in F_r.
const (
	DS_CMS  uint64 = 1 // inner commitment cm_s
	DS_CM   uint64 = 2 // outer commitment cm
	DS_SN   uint64 = 3 // serial number sn
	DS_HD   uint64 = 4 // audit handle hd
	DS_CA   uint64 = 5 // audit challenge c_a
	DS_ADL  uint64 = 6 // ADL leaf
	DS_NODE uint64 = 7 // Merkle 2-to-1 internal node
)

// HashNative computes the Poseidon2 Merkle-Damgard digest of the inputs.
func HashNative(inputs ...fr.Element) fr.Element {
	h := cposeidon2.NewMerkleDamgardHasher()
	for i := range inputs {
		b := inputs[i].Bytes() // 32-byte big-endian (one MD block)
		if _, err := h.Write(b[:]); err != nil {
			panic(err) // MD hasher Write never errors for full blocks
		}
	}
	var out fr.Element
	out.SetBytes(h.Sum(nil))
	return out
}

// HashWithDomainNative prepends the domain-separation tag as the first block.
func HashWithDomainNative(ds uint64, inputs ...fr.Element) fr.Element {
	var tag fr.Element
	tag.SetUint64(ds)
	all := make([]fr.Element, 0, len(inputs)+1)
	all = append(all, tag)
	all = append(all, inputs...)
	return HashNative(all...)
}

// HashCircuit computes the in-circuit Poseidon2 Merkle-Damgard digest.
func HashCircuit(api frontend.API, inputs ...frontend.Variable) (frontend.Variable, error) {
	h, err := gposeidon2.New(api)
	if err != nil {
		return nil, err
	}
	h.Write(inputs...)
	return h.Sum(), nil
}

// HashWithDomainCircuit prepends the domain-separation tag as the first block.
func HashWithDomainCircuit(api frontend.API, ds uint64, inputs ...frontend.Variable) (frontend.Variable, error) {
	all := make([]frontend.Variable, 0, len(inputs)+1)
	all = append(all, ds)
	all = append(all, inputs...)
	return HashCircuit(api, all...)
}
