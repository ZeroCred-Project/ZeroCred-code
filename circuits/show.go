package circuits

import (
	"github.com/consensys/gnark/frontend"
	circuitED "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"zerocred/commit"
	"zerocred/ec"
	"zerocred/merkle"
	"zerocred/nullifier"
	"zerocred/policy"
	"zerocred/upk"
)

// ShowCircuit is R_Show.
//
// Public:  nym_u', cm_s', sn', nym_v', cm', rt_CDL, 胃_p.
// Witness: usk, upk, a_s, k, a_p, nym_v(old), r, s_u, k', s_u', r', path_cm, aux.
//
// Note (manuscript): R_Show does NOT prove nym_v' = s_v'路vpk; nym_v' enters as
// an unverified public input (only hashed into cm'). Its validity is deferred
// to R_Update.
type ShowCircuit struct {
	// public statement
	NymU1Xp frontend.Variable   `gnark:",public"`
	NymU1Yp frontend.Variable   `gnark:",public"`
	NymU2Xp frontend.Variable   `gnark:",public"`
	NymU2Yp frontend.Variable   `gnark:",public"`
	CmSp    frontend.Variable   `gnark:",public"`
	SNp     frontend.Variable   `gnark:",public"`
	NymV1Xp frontend.Variable   `gnark:",public"`
	NymV1Yp frontend.Variable   `gnark:",public"`
	NymV2Xp frontend.Variable   `gnark:",public"`
	NymV2Yp frontend.Variable   `gnark:",public"`
	CMp     frontend.Variable   `gnark:",public"`
	RtCDL   frontend.Variable   `gnark:",public"`
	Theta   []frontend.Variable `gnark:",public"`

	// witness
	USK   frontend.Variable
	UPK1X frontend.Variable
	UPK1Y frontend.Variable
	UPK2X frontend.Variable
	UPK2Y frontend.Variable
	AS    []frontend.Variable
	K     frontend.Variable
	AP    []frontend.Variable
	// old verifier pseudonym (NULL=((0,0),(0,0)) for a freshly minted credential)
	NymVo1X frontend.Variable
	NymVo1Y frontend.Variable
	NymVo2X frontend.Variable
	NymVo2Y frontend.Variable
	R       frontend.Variable
	SU      frontend.Variable
	Kp      frontend.Variable
	SUp     frontend.Variable
	Rp      frontend.Variable
	PathSib []frontend.Variable
	PathBit []frontend.Variable
	Aux     []frontend.Variable

	fp policy.FP // compile-time policy module
}

// NewShowCircuit returns a template for the given attribute counts, Merkle
// depth, and presentation policy module.
func NewShowCircuit(nS, nP, depth int, fp policy.FP) *ShowCircuit {
	return &ShowCircuit{
		AS:      make([]frontend.Variable, nS),
		AP:      make([]frontend.Variable, nP),
		PathSib: make([]frontend.Variable, depth),
		PathBit: make([]frontend.Variable, depth),
		Theta:   make([]frontend.Variable, fp.NTheta(nS, nP)),
		Aux:     make([]frontend.Variable, fp.NAux(nS, nP)),
		fp:      fp,
	}
}

func (c *ShowCircuit) Define(api frontend.API) error {
	cv, err := ec.NewCurve(api)
	if err != nil {
		return err
	}
	upk1 := circuitED.Point{X: c.UPK1X, Y: c.UPK1Y}
	upk2 := circuitED.Point{X: c.UPK2X, Y: c.UPK2Y}

	// 1. key ownership
	upk.AssertKeyOwnership(api, cv, c.USK, upk1, upk2)

	// range-check attributes (搂5/搂7)
	for i := range c.AS {
		policy.AssertAttrRange(api, c.AS[i])
	}
	for i := range c.AP {
		policy.AssertAttrRange(api, c.AP[i])
	}

	// 2. old user pseudonym binds s_u
	no1, no2 := upk.Nym(cv, upk1, upk2, c.SU)
	nymUold := commit.CircuitNym{P1: no1, P2: no2}

	// 3. old inner commitment
	cmSold, err := commit.CmSCircuit(api, nymUold, c.AS, c.K)
	if err != nil {
		return err
	}

	// 4. old outer commitment (old verifier pseudonym, NULL for minted)
	nymVold := commit.CircuitNym{
		P1: circuitED.Point{X: c.NymVo1X, Y: c.NymVo1Y},
		P2: circuitED.Point{X: c.NymVo2X, Y: c.NymVo2Y},
	}
	cmOld, err := commit.CmCircuit(api, cmSold, c.AP, nymVold, c.R)
	if err != nil {
		return err
	}

	// 5. CDL membership of the old credential
	root, err := merkle.CalcRootCircuit(api, cmOld, c.PathSib, c.PathBit)
	if err != nil {
		return err
	}
	api.AssertIsEqual(root, c.RtCDL)

	// 6. serial number (spend nullifier)
	sn, err := nullifier.SnCircuit(api, upk1, upk2, c.SU)
	if err != nil {
		return err
	}
	api.AssertIsEqual(sn, c.SNp)

	// 7. new user pseudonym binds s_u'
	nn1, nn2 := upk.Nym(cv, upk1, upk2, c.SUp)
	api.AssertIsEqual(nn1.X, c.NymU1Xp)
	api.AssertIsEqual(nn1.Y, c.NymU1Yp)
	api.AssertIsEqual(nn2.X, c.NymU2Xp)
	api.AssertIsEqual(nn2.Y, c.NymU2Yp)
	nymUnew := commit.CircuitNym{
		P1: circuitED.Point{X: c.NymU1Xp, Y: c.NymU1Yp},
		P2: circuitED.Point{X: c.NymU2Xp, Y: c.NymU2Yp},
	}

	// 8. new inner commitment
	cmSnew, err := commit.CmSCircuit(api, nymUnew, c.AS, c.Kp)
	if err != nil {
		return err
	}
	api.AssertIsEqual(cmSnew, c.CmSp)

	// 9. new outer commitment (binds the (unverified) verifier pseudonym nym_v')
	nymVnew := commit.CircuitNym{
		P1: circuitED.Point{X: c.NymV1Xp, Y: c.NymV1Yp},
		P2: circuitED.Point{X: c.NymV2Xp, Y: c.NymV2Yp},
	}
	cmNew, err := commit.CmCircuit(api, cmSnew, c.AP, nymVnew, c.Rp)
	if err != nil {
		return err
	}
	api.AssertIsEqual(cmNew, c.CMp)

	// 10. presentation policy f_p(a_s, a_p) = 1
	ok, err := c.fp.EvalCircuit(api, c.AS, c.AP, c.Theta, c.Aux)
	if err != nil {
		return err
	}
	api.AssertIsEqual(ok, 1)
	return nil
}
