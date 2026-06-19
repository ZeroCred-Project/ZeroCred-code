package protocol

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"zerocred/merkle"
)

// Ledgers holds the four on-chain accumulators:
//
//	CDL 鈥?credential commitment Merkle tree (leaves = cm)
//	ADL 鈥?audit-authorization Merkle tree (leaves = 未_leaf)
//	SNL 鈥?serial-number nullifier set (double-spend prevention)
//	HDL 鈥?audit-handle nullifier set
//
// CDL/ADL also remember each leaf's index so a membership path can be produced
// at proving time against the current tree state.
type Ledgers struct {
	CDL *merkle.Tree
	ADL *merkle.Tree

	cdlIdx map[string]uint64
	adlIdx map[string]uint64

	SNL map[string]bool
	HDL map[string]bool
}

// NewLedgers creates empty CDL/ADL of the given depth plus empty nullifier sets.
func NewLedgers(depth int) *Ledgers {
	return &Ledgers{
		CDL:    merkle.NewTree(depth),
		ADL:    merkle.NewTree(depth),
		cdlIdx: make(map[string]uint64),
		adlIdx: make(map[string]uint64),
		SNL:    make(map[string]bool),
		HDL:    make(map[string]bool),
	}
}

func lkey(e fr.Element) string {
	b := e.Bytes()
	return string(b[:])
}

// InsertCDL appends cm to the CDL and records its index.
func (l *Ledgers) InsertCDL(cm fr.Element) {
	idx := l.CDL.Append(cm)
	l.cdlIdx[lkey(cm)] = idx
}

// CDLPath returns (root, siblings, bits) proving cm 鈭?CDL at the current state.
func (l *Ledgers) CDLPath(cm fr.Element) (fr.Element, []fr.Element, []bool) {
	sib, bits := l.CDL.Prove(l.cdlIdx[lkey(cm)])
	return l.CDL.Root(), sib, bits
}

// InsertADL appends 未_leaf to the ADL and records its index.
func (l *Ledgers) InsertADL(delta fr.Element) {
	idx := l.ADL.Append(delta)
	l.adlIdx[lkey(delta)] = idx
}

// ADLPath returns (root, siblings, bits) proving 未_leaf 鈭?ADL at the current state.
func (l *Ledgers) ADLPath(delta fr.Element) (fr.Element, []fr.Element, []bool) {
	sib, bits := l.ADL.Prove(l.adlIdx[lkey(delta)])
	return l.ADL.Root(), sib, bits
}

// HasSN / AddSN manage the serial-number nullifier set.
func (l *Ledgers) HasSN(sn fr.Element) bool { return l.SNL[lkey(sn)] }
func (l *Ledgers) AddSN(sn fr.Element)      { l.SNL[lkey(sn)] = true }

// HasHD / AddHD manage the audit-handle nullifier set.
func (l *Ledgers) HasHD(hd fr.Element) bool { return l.HDL[lkey(hd)] }
func (l *Ledgers) AddHD(hd fr.Element)      { l.HDL[lkey(hd)] = true }
