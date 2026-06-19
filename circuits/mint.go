// Package circuits assembles the full ZeroCred relations R_Mint / R_Show /
// R_Update (manuscript 搂Concrete Construction) from the tested
// sub-gadgets (ec, upk, commit, nullifier, schnorr, merkle, policy).
package circuits

import (
	"github.com/consensys/gnark/frontend"
	circuitED "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"zerocred/commit"
	"zerocred/ec"
	"zerocred/policy"
	"zerocred/upk"
)

// MintCircuit is R_Mint.
//
// Public statement: nym_u (two points), cm_s.
// Witness:          usk, upk (two points), s_u, a_s (N_s), k.
//
// Constraints:
//  1. upk_2 = usk 鈯?upk_1                         (key ownership)
//  2. nym_{u,i} = s_u 鈯?upk_i                      (pseudonym binds s_u)
//  3. cm_s = Poseidon(DS_CMS, nym_u, a_s, k)
type MintCircuit struct {
	// public statement
	NymU1X frontend.Variable `gnark:",public"`
	NymU1Y frontend.Variable `gnark:",public"`
	NymU2X frontend.Variable `gnark:",public"`
	NymU2Y frontend.Variable `gnark:",public"`
	CmS    frontend.Variable `gnark:",public"`

	// witness
	USK   frontend.Variable
	UPK1X frontend.Variable
	UPK1Y frontend.Variable
	UPK2X frontend.Variable
	UPK2Y frontend.Variable
	SU    frontend.Variable
	AS    []frontend.Variable
	K     frontend.Variable
}

// NewMintCircuit returns an empty MintCircuit template for the given private
// attribute count (for Compile / witness allocation).
func NewMintCircuit(nS int) *MintCircuit {
	return &MintCircuit{AS: make([]frontend.Variable, nS)}
}

func (c *MintCircuit) Define(api frontend.API) error {
	cv, err := ec.NewCurve(api)
	if err != nil {
		return err
	}

	upk1 := circuitED.Point{X: c.UPK1X, Y: c.UPK1Y}
	upk2 := circuitED.Point{X: c.UPK2X, Y: c.UPK2Y}
	nymU := commit.CircuitNym{
		P1: circuitED.Point{X: c.NymU1X, Y: c.NymU1Y},
		P2: circuitED.Point{X: c.NymU2X, Y: c.NymU2Y},
	}

	// 1. key ownership
	upk.AssertKeyOwnership(api, cv, c.USK, upk1, upk2)

	// 2. pseudonym binds s_u
	n1, n2 := upk.Nym(cv, upk1, upk2, c.SU)
	api.AssertIsEqual(n1.X, c.NymU1X)
	api.AssertIsEqual(n1.Y, c.NymU1Y)
	api.AssertIsEqual(n2.X, c.NymU2X)
	api.AssertIsEqual(n2.Y, c.NymU2Y)

	// implicit: range-check private attributes (搂5/搂7)
	for i := range c.AS {
		policy.AssertAttrRange(api, c.AS[i])
	}

	// 3. inner commitment
	cmS, err := commit.CmSCircuit(api, nymU, c.AS, c.K)
	if err != nil {
		return err
	}
	api.AssertIsEqual(cmS, c.CmS)
	return nil
}
