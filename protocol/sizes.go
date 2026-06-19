package protocol

import (
	"bytes"
	"fmt"
	"io"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"zerocred/ec"
	"zerocred/state"
)

// scalarBytes is the wire size of an F_r element (Jubjub/BLS scalar).
func scalarBytes() int {
	var e fr.Element
	b := e.Bytes()
	return len(b)
}

// pointBytes is the wire size of a (compressed) Jubjub affine point.
func pointBytes() int {
	p := ec.Base()
	return len(p.Marshal())
}

func wtSize(w io.WriterTo) int {
	var b bytes.Buffer
	if _, err := w.WriteTo(&b); err != nil {
		return -1
	}
	return b.Len()
}

func nymBytes() int { return 2 * pointBytes() } // (P1, P2)

func priStateBytes(p state.PriState) int {
	s, pt := scalarBytes(), pointBytes()
	// USK + K + Su + Sv (4 scalars) + UPK (2 points) + As (Ns scalars)
	return 4*s + 2*pt + len(p.As)*s
}

func pubStateBytes(p state.PubState) int {
	s, pt := scalarBytes(), pointBytes()
	// NymU (2pt) + NymV (2pt) + SN,CmS,Cm,R,HD (5 scalars) + Ap (Np) + F (|胃|) + 蟺
	n := 4*pt + 5*s + len(p.Ap)*s + len(p.F)*s
	if p.Pi != nil {
		n += wtSize(p.Pi)
	}
	return n
}

func audStateBytes(p state.AudState) int {
	s, pt := scalarBytes(), pointBytes()
	// NymV (2pt) + Fa (|胃_a|) + Delta(R: 1pt, Z: 1 scalar)
	return 2*pt + len(p.Fa)*s + pt + s
}

// SizeReport renders the byte sizes of all important variables, the CRS, and the
// three state structs, using a sample (pri, pub, aud) for the variable-length
// fields (attribute vectors, policy blocks, proof).
func (e *Engine) SizeReport(pri state.PriState, pub state.PubState, aud state.AudState) string {
	s, pt := scalarBytes(), pointBytes()
	var b bytes.Buffer

	fmt.Fprintf(&b, "Variable sizes (N_s=%d, N_p=%d):\n", e.Cfg.Ns, e.Cfg.Np)
	fmt.Fprintf(&b, "%-26s | %8s | %s\n", "variable", "bytes", "composition")
	fmt.Fprintln(&b, "---------------------------+----------+---------------------------")
	row := func(name string, n int, comp string) {
		fmt.Fprintf(&b, "%-26s | %8d | %s\n", name, n, comp)
	}

	row("scalar (F_r)", s, "1 field element")
	row("point (Jubjub)", pt, "compressed affine")
	row("usk / vsk", s, "1 scalar")
	row("upk / vpk", nymBytes(), "2 points")
	row("nym_u / nym_v", nymBytes(), "2 points")
	row("cm_s", s, "1 scalar (Poseidon)")
	row("cm", s, "1 scalar (Poseidon)")
	row("sn (serial nullifier)", s, "1 scalar")
	row("hd (audit handle)", s, "1 scalar")
	row("未 (R_a, z_a)", pt+s, "1 point + 1 scalar")
	row("胃_p (presentation)", e.Cfg.FP.NTheta(e.Cfg.Ns, e.Cfg.Np)*s, fmt.Sprintf("%d scalars", e.Cfg.FP.NTheta(e.Cfg.Ns, e.Cfg.Np)))
	row("胃_a (update)", e.Cfg.FA.NTheta(e.Cfg.Ns, e.Cfg.Np)*s, fmt.Sprintf("%d scalars", e.Cfg.FA.NTheta(e.Cfg.Ns, e.Cfg.Np)))
	if pub.Pi != nil {
		row("蟺 (Groth16 proof)", wtSize(pub.Pi), "constant size")
	}

	fmt.Fprintln(&b, "---------------------------+----------+---------------------------")
	row("PriState", priStateBytes(pri), "private credential state")
	row("PubState", pubStateBytes(pub), "public state incl. 蟺")
	row("AudState", audStateBytes(aud), "audit authorization")

	fmt.Fprintln(&b, "---------------------------+----------+---------------------------")
	row("CRS Mint  (pk / vk)", wtSize(e.mintPK), fmt.Sprintf("vk=%dB", wtSize(e.mintVK)))
	row("CRS Show  (pk / vk)", wtSize(e.showPK), fmt.Sprintf("vk=%dB", wtSize(e.showVK)))
	row("CRS Update(pk / vk)", wtSize(e.updatePK), fmt.Sprintf("vk=%dB", wtSize(e.updateVK)))
	return b.String()
}
