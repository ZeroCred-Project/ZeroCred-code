// Package merkle implements the fixed-depth Poseidon Merkle tree convention of
// Reusing the poseidon module for hashing.
//
//	leaf:          the value itself (e.g. cm), not re-hashed
//	internal node: Poseidon(DS_NODE, left, right)
//	path:          depth siblings + depth direction bits
//	direction bit: 0 = current node is the LEFT child, 1 = current is the RIGHT child
//
// Native CalcRoot and the in-circuit CalcRoot fold identically, so a path that
// verifies natively verifies in-circuit and vice-versa.
package merkle

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"
	"zerocred/poseidon"
)

// hashNode computes the native internal-node hash.
func hashNode(left, right fr.Element) fr.Element {
	return poseidon.HashWithDomainNative(poseidon.DS_NODE, left, right)
}

// CalcRootNative folds leaf with its authentication path to the root (native).
func CalcRootNative(leaf fr.Element, siblings []fr.Element, indexBits []bool) fr.Element {
	cur := leaf
	for i := range siblings {
		if indexBits[i] {
			cur = hashNode(siblings[i], cur) // current is the right child
		} else {
			cur = hashNode(cur, siblings[i]) // current is the left child
		}
	}
	return cur
}

// CalcRootCircuit folds leaf with its authentication path to the root in-circuit.
// indexBits are constrained Boolean.
func CalcRootCircuit(api frontend.API, leaf frontend.Variable, siblings, indexBits []frontend.Variable) (frontend.Variable, error) {
	cur := leaf
	for i := range siblings {
		api.AssertIsBoolean(indexBits[i])
		// bit==1 -> (left,right)=(sibling,cur); bit==0 -> (cur,sibling)
		left := api.Select(indexBits[i], siblings[i], cur)
		right := api.Select(indexBits[i], cur, siblings[i])
		h, err := poseidon.HashWithDomainCircuit(api, poseidon.DS_NODE, left, right)
		if err != nil {
			return nil, err
		}
		cur = h
	}
	return cur, nil
}

// Tree is an append-only fixed-depth Poseidon Merkle tree (sparse storage).
type Tree struct {
	depth int
	zeros []fr.Element             // zeros[l] = default hash at level l (empty subtree)
	nodes map[[2]uint64]fr.Element // (level, index) -> hash, only filled positions
	count uint64                   // number of appended leaves
}

// NewTree returns an empty tree of the given depth (capacity 2^depth leaves).
func NewTree(depth int) *Tree {
	zeros := make([]fr.Element, depth+1)
	// zeros[0] = 0 (empty leaf). zeros[l] = H(zeros[l-1], zeros[l-1]).
	for l := 1; l <= depth; l++ {
		zeros[l] = hashNode(zeros[l-1], zeros[l-1])
	}
	return &Tree{depth: depth, zeros: zeros, nodes: make(map[[2]uint64]fr.Element)}
}

func (t *Tree) node(level int, index uint64) fr.Element {
	if v, ok := t.nodes[[2]uint64{uint64(level), index}]; ok {
		return v
	}
	return t.zeros[level]
}

func (t *Tree) set(level int, index uint64, v fr.Element) {
	t.nodes[[2]uint64{uint64(level), index}] = v
}

// Append inserts a leaf at the next free index and returns that index.
func (t *Tree) Append(leaf fr.Element) uint64 {
	idx := t.count
	t.set(0, idx, leaf)
	cur := idx
	for level := 0; level < t.depth; level++ {
		parent := cur / 2
		left := t.node(level, parent*2)
		right := t.node(level, parent*2+1)
		t.set(level+1, parent, hashNode(left, right))
		cur = parent
	}
	t.count++
	return idx
}

// Root returns the current Merkle root.
func (t *Tree) Root() fr.Element {
	return t.node(t.depth, 0)
}

// Prove returns the authentication path (siblings, direction bits) for index.
func (t *Tree) Prove(index uint64) (siblings []fr.Element, indexBits []bool) {
	siblings = make([]fr.Element, t.depth)
	indexBits = make([]bool, t.depth)
	cur := index
	for level := 0; level < t.depth; level++ {
		if cur%2 == 0 {
			siblings[level] = t.node(level, cur+1)
			indexBits[level] = false // current is left child
		} else {
			siblings[level] = t.node(level, cur-1)
			indexBits[level] = true // current is right child
		}
		cur /= 2
	}
	return siblings, indexBits
}

// Depth returns the tree depth.
func (t *Tree) Depth() int { return t.depth }
