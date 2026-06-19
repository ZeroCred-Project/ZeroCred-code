package circuits

import (
	"github.com/consensys/gnark/frontend"
	circuitED "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"zerocred/commit"
	"zerocred/ec"
	"zerocred/merkle"
	"zerocred/nullifier"
	"zerocred/policy"
	"zerocred/schnorr"
	"zerocred/upk"
)

// UpdateCircuit is R_Update.
//
// Public:  nym_u鈥? cm_s鈥? sn鈥? hd鈥? cm鈥? rt_CDL, rt_ADL, vpk, nym_v'.
// Witness: usk, upk, a_s', k', a_p', r', s_u', s_v', k鈥? s_u鈥? r鈥? R_a, z_a,
//
//	path_cm', path_未', aux_a, 胃_a.
//
// 胃_a (Theta) is shared by the audit challenge c_a (constraints 8-9) and the
// update function f_a (constraint 10), matching the manuscript.
// f_a is hidden by making Theta a private witness.
type UpdateCircuit struct {
	// public statement
	NymU1Xpp frontend.Variable   `gnark:",public"`
	NymU1Ypp frontend.Variable   `gnark:",public"`
	NymU2Xpp frontend.Variable   `gnark:",public"`
	NymU2Ypp frontend.Variable   `gnark:",public"`
	CmSpp    frontend.Variable   `gnark:",public"`
	SNpp     frontend.Variable   `gnark:",public"`
	HDpp     frontend.Variable   `gnark:",public"`
	CMpp     frontend.Variable   `gnark:",public"`
	RtCDL    frontend.Variable   `gnark:",public"`
	RtADL    frontend.Variable   `gnark:",public"`
	VPK1X    frontend.Variable   `gnark:",public"`
	VPK1Y    frontend.Variable   `gnark:",public"`
	VPK2X    frontend.Variable   `gnark:",public"`
	VPK2Y    frontend.Variable   `gnark:",public"`
	NymV1Xp  frontend.Variable   `gnark:",public"`
	NymV1Yp  frontend.Variable   `gnark:",public"`
	NymV2Xp  frontend.Variable   `gnark:",public"`
	NymV2Yp  frontend.Variable   `gnark:",public"`
	// \theta_a is part of the witness, not public
	Theta []frontend.Variable

	// witness
	USK          frontend.Variable
	UPK1X        frontend.Variable
	UPK1Y        frontend.Variable
	UPK2X        frontend.Variable
	UPK2Y        frontend.Variable
	ASp          []frontend.Variable // a_s'
	Kp           frontend.Variable   // k'
	APp          []frontend.Variable // a_p'
	Rp           frontend.Variable   // r'
	SUp          frontend.Variable   // s_u'
	SVp          frontend.Variable   // s_v'
	Kpp          frontend.Variable   // k''
	SUpp         frontend.Variable   // s_u''
	Rpp          frontend.Variable   // r''
	Ra1X         frontend.Variable   // R_a
	Ra1Y         frontend.Variable
	ZA           frontend.Variable // z_a
	PathCmSib    []frontend.Variable
	PathCmBit    []frontend.Variable
	PathDeltaSib []frontend.Variable
	PathDeltaBit []frontend.Variable
	AuxA         []frontend.Variable

	fa policy.FA // compile-time update module
}

// NewUpdateCircuit returns a template for the given attribute counts, Merkle
// depth, and update policy module.
func NewUpdateCircuit(nS, nP, depth int, fa policy.FA) *UpdateCircuit {
	return &UpdateCircuit{
		ASp:          make([]frontend.Variable, nS),
		APp:          make([]frontend.Variable, nP),
		PathCmSib:    make([]frontend.Variable, depth),
		PathCmBit:    make([]frontend.Variable, depth),
		PathDeltaSib: make([]frontend.Variable, depth),
		PathDeltaBit: make([]frontend.Variable, depth),
		Theta:        make([]frontend.Variable, fa.NTheta(nS, nP)),
		AuxA:         make([]frontend.Variable, fa.NAux(nS, nP)),
		fa:           fa,
	}
}

func (c *UpdateCircuit) Define(api frontend.API) error {
	cv, err := ec.NewCurve(api)
	if err != nil {
		return err
	}
	upk1 := circuitED.Point{X: c.UPK1X, Y: c.UPK1Y}
	upk2 := circuitED.Point{X: c.UPK2X, Y: c.UPK2Y}
	vpk1 := circuitED.Point{X: c.VPK1X, Y: c.VPK1Y}
	vpk2 := circuitED.Point{X: c.VPK2X, Y: c.VPK2Y}
	nymVp1 := circuitED.Point{X: c.NymV1Xp, Y: c.NymV1Yp}
	nymVp2 := circuitED.Point{X: c.NymV2Xp, Y: c.NymV2Yp}
	Ra := circuitED.Point{X: c.Ra1X, Y: c.Ra1Y}

	// 1. key ownership
	upk.AssertKeyOwnership(api, cv, c.USK, upk1, upk2)

	// range-check old attributes
	for i := range c.ASp {
		policy.AssertAttrRange(api, c.ASp[i])
	}
	for i := range c.APp {
		policy.AssertAttrRange(api, c.APp[i])
	}

	// 2. old user pseudonym binds s_u'
	nu1, nu2 := upk.Nym(cv, upk1, upk2, c.SUp)
	nymUp := commit.CircuitNym{P1: nu1, P2: nu2}

	// 3. old inner commitment
	cmSp, err := commit.CmSCircuit(api, nymUp, c.ASp, c.Kp)
	if err != nil {
		return err
	}

	// 4. verifier pseudonym binds s_v'  (verified here, unlike Show)
	vv1, vv2 := upk.Nym(cv, vpk1, vpk2, c.SVp)
	api.AssertIsEqual(vv1.X, c.NymV1Xp)
	api.AssertIsEqual(vv1.Y, c.NymV1Yp)
	api.AssertIsEqual(vv2.X, c.NymV2Xp)
	api.AssertIsEqual(vv2.Y, c.NymV2Yp)
	nymVp := commit.CircuitNym{P1: nymVp1, P2: nymVp2}

	// 5. old outer commitment
	cmP, err := commit.CmCircuit(api, cmSp, c.APp, nymVp, c.Rp)
	if err != nil {
		return err
	}

	// 6. CDL membership
	rootC, err := merkle.CalcRootCircuit(api, cmP, c.PathCmSib, c.PathCmBit)
	if err != nil {
		return err
	}
	api.AssertIsEqual(rootC, c.RtCDL)

	// 7. ADL membership of the audit leaf
	delta, err := nullifier.AdlLeafCircuit(api, Ra, c.ZA)
	if err != nil {
		return err
	}
	rootA, err := merkle.CalcRootCircuit(api, delta, c.PathDeltaSib, c.PathDeltaBit)
	if err != nil {
		return err
	}
	api.AssertIsEqual(rootA, c.RtADL)

	// 8-9. audit challenge c_a + in-circuit Schnorr verification
	if err := schnorr.AssertValid(api, cv, Ra, nymVp1, nymVp2, c.ZA, c.Theta); err != nil {
		return err
	}

	// 10. update function (a_s'',a_p'') = f_a(a_s',a_p'); outputs range-checked inside
	aSpp, aPpp, err := c.fa.EvalCircuit(api, c.ASp, c.APp, c.Theta, c.AuxA)
	if err != nil {
		return err
	}

	// 11. spend nullifier
	sn, err := nullifier.SnCircuit(api, upk1, upk2, c.SUp)
	if err != nil {
		return err
	}
	api.AssertIsEqual(sn, c.SNpp)

	// 12. audit handle
	hd, err := nullifier.HdCircuit(api, vpk1, vpk2, c.SVp)
	if err != nil {
		return err
	}
	api.AssertIsEqual(hd, c.HDpp)

	// 13. new user pseudonym binds s_u''
	nw1, nw2 := upk.Nym(cv, upk1, upk2, c.SUpp)
	api.AssertIsEqual(nw1.X, c.NymU1Xpp)
	api.AssertIsEqual(nw1.Y, c.NymU1Ypp)
	api.AssertIsEqual(nw2.X, c.NymU2Xpp)
	api.AssertIsEqual(nw2.Y, c.NymU2Ypp)
	nymUnew := commit.CircuitNym{
		P1: circuitED.Point{X: c.NymU1Xpp, Y: c.NymU1Ypp},
		P2: circuitED.Point{X: c.NymU2Xpp, Y: c.NymU2Ypp},
	}

	// 14. new inner commitment
	cmSpp, err := commit.CmSCircuit(api, nymUnew, aSpp, c.Kpp)
	if err != nil {
		return err
	}
	api.AssertIsEqual(cmSpp, c.CmSpp)

	// 15. new outer commitment (NULL verifier pseudonym)
	cmPP, err := commit.CmCircuit(api, cmSpp, aPpp, commit.NullCircuitNym(), c.Rpp)
	if err != nil {
		return err
	}
	api.AssertIsEqual(cmPP, c.CMpp)
	return nil
}
