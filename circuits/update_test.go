package circuits

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/test"
	"zerocred/commit"
	"zerocred/merkle"
	"zerocred/nullifier"
	"zerocred/policy"
	"zerocred/schnorr"
	"zerocred/upk"
)

const (
	updNS    = 16
	updNP    = 4
	updDepth = 32
	updD     = 100
)

var updFA = policy.Add{J: 0}

func frVecFromBig(xs []*big.Int) []fr.Element {
	out := make([]fr.Element, len(xs))
	for i := range xs {
		out[i] = frFromBig(xs[i])
	}
	return out
}

// coreUpdate builds a fully-consistent Update assignment for a given f_a module,
// pre-set old attributes, and the module's 胃_a / aux. The new attributes are
// derived via fa.EvalNative so native and circuit agree.
func coreUpdate(t *testing.T, fa policy.FA, aSp, aPp []fr.Element, theta, aux []*big.Int) *UpdateCircuit {
	t.Helper()
	k, err := upk.KeyGen()
	if err != nil {
		t.Fatal(err)
	}
	v, err := upk.KeyGen()
	if err != nil {
		t.Fatal(err)
	}
	sup := randScalar(t)
	svp := randScalar(t)
	supp := randScalar(t)

	var kp, kpp, rp, rpp fr.Element
	kp.SetRandom()
	kpp.SetRandom()
	rp.SetRandom()
	rpp.SetRandom()

	// old credential
	nu1, nu2 := upk.NymNative(k.UPK1, k.UPK2, sup)
	cmSp := commit.CmSNative(commit.Nym{P1: nu1, P2: nu2}, aSp, kp)
	nv1, nv2 := upk.NymNative(v.UPK1, v.UPK2, svp)
	cmP := commit.CmNative(cmSp, aPp, commit.Nym{P1: nv1, P2: nv2}, rp)

	trC := merkle.NewTree(updDepth)
	idxC := trC.Append(cmP)
	rtCDL := trC.Root()
	sibC, bitC := trC.Prove(idxC)

	// audit authorization over 胃_a
	thetaFr := frVecFromBig(theta)
	sig, err := schnorr.Sign(v.USK, nv1, nv2, thetaFr)
	if err != nil {
		t.Fatal(err)
	}
	var zaFr fr.Element
	zaFr.SetBigInt(sig.Z)
	delta := nullifier.AdlLeafNative(sig.R, zaFr)

	trA := merkle.NewTree(updDepth)
	idxA := trA.Append(delta)
	rtADL := trA.Root()
	sibD, bitD := trA.Prove(idxA)

	// new attributes via the native policy (mirrors circuit)
	aSppB, aPppB := fa.EvalNative(toBigs(aSp), toBigs(aPp), theta, aux)
	aSpp := frVecFromBig(aSppB)
	aPpp := frVecFromBig(aPppB)

	var supFr, svpFr fr.Element
	supFr.SetBigInt(sup)
	svpFr.SetBigInt(svp)
	sn := nullifier.SnNative(k.UPK1, k.UPK2, supFr)
	hd := nullifier.HdNative(v.UPK1, v.UPK2, svpFr)

	nw1, nw2 := upk.NymNative(k.UPK1, k.UPK2, supp)
	cmSpp := commit.CmSNative(commit.Nym{P1: nw1, P2: nw2}, aSpp, kpp)
	cmPP := commit.CmNative(cmSpp, aPpp, commit.NullNym(), rpp)

	mkPath := func(sib []fr.Element, bit []bool) ([]frontend.Variable, []frontend.Variable) {
		sv := make([]frontend.Variable, updDepth)
		bv := make([]frontend.Variable, updDepth)
		for i := 0; i < updDepth; i++ {
			sv[i] = bi(&sib[i])
			if bit[i] {
				bv[i] = 1
			} else {
				bv[i] = 0
			}
		}
		return sv, bv
	}
	cmSibV, cmBitV := mkPath(sibC, bitC)
	dSibV, dBitV := mkPath(sibD, bitD)

	return &UpdateCircuit{
		NymU1Xpp: bi(&nw1.X), NymU1Ypp: bi(&nw1.Y), NymU2Xpp: bi(&nw2.X), NymU2Ypp: bi(&nw2.Y),
		CmSpp: bi(&cmSpp),
		SNpp:  bi(&sn),
		HDpp:  bi(&hd),
		CMpp:  bi(&cmPP),
		RtCDL: bi(&rtCDL),
		RtADL: bi(&rtADL),
		VPK1X: bi(&v.UPK1.X), VPK1Y: bi(&v.UPK1.Y), VPK2X: bi(&v.UPK2.X), VPK2Y: bi(&v.UPK2.Y),
		NymV1Xp: bi(&nv1.X), NymV1Yp: bi(&nv1.Y), NymV2Xp: bi(&nv2.X), NymV2Yp: bi(&nv2.Y),
		Theta: bigVars(theta), // this is now a witness
		USK:   k.USK,
		UPK1X: bi(&k.UPK1.X), UPK1Y: bi(&k.UPK1.Y), UPK2X: bi(&k.UPK2.X), UPK2Y: bi(&k.UPK2.Y),
		ASp: attrVars(aSp), Kp: bi(&kp), APp: attrVars(aPp), Rp: bi(&rp),
		SUp: sup, SVp: svp, Kpp: bi(&kpp), SUpp: supp, Rpp: bi(&rpp),
		Ra1X: bi(&sig.R.X), Ra1Y: bi(&sig.R.Y), ZA: sig.Z,
		PathCmSib: cmSibV, PathCmBit: cmBitV,
		PathDeltaSib: dSibV, PathDeltaBit: dBitV,
		AuxA: bigVars(aux),
		fa:   fa,
	}
}

func updateWitness(t *testing.T) *UpdateCircuit {
	aSp := randAttrs(updNS)
	aSp[0].SetUint64(30)
	aPp := randAttrs(updNP)
	return coreUpdate(t, updFA, aSp, aPp, []*big.Int{big.NewInt(updD)}, nil)
}

func TestUpdateValid(t *testing.T) {
	assert := test.NewAssert(t)
	good := updateWitness(t)

	badSN := *good
	badSN.SNpp = new(big.Int).Add(good.SNpp.(*big.Int), big.NewInt(1))
	badHD := *good
	badHD.HDpp = new(big.Int).Add(good.HDpp.(*big.Int), big.NewInt(1))
	badCM := *good
	badCM.CMpp = new(big.Int).Add(good.CMpp.(*big.Int), big.NewInt(1))
	badZA := *good
	badZA.ZA = new(big.Int).Add(good.ZA.(*big.Int), big.NewInt(1))

	assert.CheckCircuit(
		NewUpdateCircuit(updNS, updNP, updDepth, updFA),
		test.WithValidAssignment(good),
		test.WithInvalidAssignment(&badSN),
		test.WithInvalidAssignment(&badHD),
		test.WithInvalidAssignment(&badCM),
		test.WithInvalidAssignment(&badZA),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16),
	)
}

func TestUpdateConstraints(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, NewUpdateCircuit(updNS, updNP, updDepth, updFA))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("R_Update (N_s=%d,N_p=%d,depth=%d,f_a=Add): %d constraints", updNS, updNP, updDepth, ccs.GetNbConstraints())
}
