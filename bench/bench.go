// Package bench drives a full ZeroCred lifecycle and surfaces the per-relation
// Groth16 benchmark metrics (constraints, compile/setup/prove/verify time,
// proof size) collected by the protocol engine.
package bench

import (
	"fmt"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"zerocred/commit"
	"zerocred/policy"
	"zerocred/protocol"
	"zerocred/state"
)

func frU(x uint64) fr.Element {
	var e fr.Element
	e.SetUint64(x)
	return e
}

// Sample carries representative states produced by a full lifecycle run, used
// for the size report (the post-Show pri'/pub' carry a real nym_v' + 胃_p + 蟺).
type Sample struct {
	Engine *protocol.Engine
	Pri    state.PriState
	Pub    state.PubState
	Aud    state.AudState
}

// Run performs Setup + one Mint -> Show -> Audit -> Update pass for the given
// policies (with witnesses chosen to satisfy them). The returned Engine's
// Timings/Report/SizeReport reflect a real prove+verify of each relation, and
// the Sample carries representative states.
//
// fpTheta/faTheta are the public policy parameters; aS0 is the value placed in
// a_s[0] (the index the default Threshold/Add modules act on).
func Run(fp policy.FP, fa policy.FA, aS0 uint64, fpTheta, faTheta []fr.Element) (Sample, error) {
	e, err := protocol.Setup(protocol.DefaultConfig(fp, fa))
	if err != nil {
		return Sample{}, fmt.Errorf("setup: %w", err)
	}
	e.AvgIters = 50 // average every timed prove/verify/native op over 50 runs

	uk, err := e.KeyGen()
	if err != nil {
		return Sample{}, fmt.Errorf("keygen: %w", err)
	}
	ver, err := e.VKeyGen()
	if err != nil {
		return Sample{}, fmt.Errorf("vkeygen: %w", err)
	}
	vpk := commit.Nym{P1: ver.UPK1, P2: ver.UPK2}

	var aS [state.Ns]fr.Element
	aS[0] = frU(aS0)
	for i := 1; i < state.Ns; i++ {
		aS[i] = frU(uint64(i))
	}
	var aP [state.Np]fr.Element
	for i := 0; i < state.Np; i++ {
		aP[i] = frU(uint64(100 + i))
	}

	pri, pub, err := e.Mint(uk, aS, aP)
	if err != nil {
		return Sample{}, fmt.Errorf("mint: %w", err)
	}
	pri2, pub2, err := e.Show(pri, pub, vpk, fpTheta, nil)
	if err != nil {
		return Sample{}, fmt.Errorf("show: %w", err)
	}
	aud, err := e.Audit(ver, pub2, faTheta)
	if err != nil {
		return Sample{}, fmt.Errorf("audit: %w", err)
	}
	if _, _, err := e.Update(pri2, pub2, aud, vpk, nil); err != nil {
		return Sample{}, fmt.Errorf("update: %w", err)
	}
	return Sample{Engine: e, Pri: pri2, Pub: pub2, Aud: aud}, nil
}

// RunDefault benchmarks the representative configuration
// f_p = Poly(deg 2): 3路a_s[0]^2 + 2路a_s[0] + 1 >= 86, and
// f_a = Affine: a_s[0]鈥?= 3路a_s[0]' + 7, on a_s[0] = 5 (so the Poly predicate
// holds with equality: 75 + 10 + 1 = 86).
func RunDefault() (Sample, error) {
	return Run(policy.Poly{J: 0, Deg: 2}, policy.Affine{J: 0}, 5,
		[]fr.Element{frU(1), frU(2), frU(3), frU(86)}, []fr.Element{frU(3), frU(7)})
}
