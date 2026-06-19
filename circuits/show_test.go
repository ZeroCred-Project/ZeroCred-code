package circuits

import (
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/test"
	"zerocred/commit"
	"zerocred/ec"
	"zerocred/merkle"
	"zerocred/nullifier"
	"zerocred/policy"
	"zerocred/upk"
)

const (
	showNS    = 16
	showNP    = 4
	showDepth = 32
	threshT   = 18
)

var showFP = policy.Threshold{J: 0}

func frFromBig(a *big.Int) fr.Element {
	var e fr.Element
	e.SetBigInt(a)
	return e
}

func randScalar(t *testing.T) *big.Int {
	t.Helper()
	s, err := rand.Int(rand.Reader, ec.Order())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func toBigs(a []fr.Element) []*big.Int {
	out := make([]*big.Int, len(a))
	for i := range a {
		out[i] = bi(&a[i])
	}
	return out
}

func bigVars(xs []*big.Int) []frontend.Variable {
	out := make([]frontend.Variable, len(xs))
	for i := range xs {
		out[i] = xs[i]
	}
	return out
}

// coreShow builds a fully-consistent Show assignment for a given f_p module,
// pre-set attributes, and the module's 胃_p / aux.
func coreShow(t *testing.T, fp policy.FP, aS, aP []fr.Element, theta, aux []*big.Int) *ShowCircuit {
	t.Helper()
	k, err := upk.KeyGen()
	if err != nil {
		t.Fatal(err)
	}
	v, err := upk.KeyGen()
	if err != nil {
		t.Fatal(err)
	}
	su := randScalar(t)
	sup := randScalar(t)
	svp := randScalar(t)

	var kk, kkp, r, rp fr.Element
	kk.SetRandom()
	kkp.SetRandom()
	r.SetRandom()
	rp.SetRandom()

	no1, no2 := upk.NymNative(k.UPK1, k.UPK2, su)
	cmSold := commit.CmSNative(commit.Nym{P1: no1, P2: no2}, aS, kk)
	cmOld := commit.CmNative(cmSold, aP, commit.NullNym(), r)

	tr := merkle.NewTree(showDepth)
	idx := tr.Append(cmOld)
	root := tr.Root()
	sibs, bits := tr.Prove(idx)

	var suFr fr.Element
	suFr.SetBigInt(su)
	sn := nullifier.SnNative(k.UPK1, k.UPK2, suFr)

	nn1, nn2 := upk.NymNative(k.UPK1, k.UPK2, sup)
	cmSnew := commit.CmSNative(commit.Nym{P1: nn1, P2: nn2}, aS, kkp)
	nv1, nv2 := upk.NymNative(v.UPK1, v.UPK2, svp)
	cmNew := commit.CmNative(cmSnew, aP, commit.Nym{P1: nv1, P2: nv2}, rp)

	sibVars := make([]frontend.Variable, showDepth)
	bitVars := make([]frontend.Variable, showDepth)
	for i := 0; i < showDepth; i++ {
		sibVars[i] = bi(&sibs[i])
		if bits[i] {
			bitVars[i] = 1
		} else {
			bitVars[i] = 0
		}
	}

	return &ShowCircuit{
		NymU1Xp: bi(&nn1.X), NymU1Yp: bi(&nn1.Y), NymU2Xp: bi(&nn2.X), NymU2Yp: bi(&nn2.Y),
		CmSp:    bi(&cmSnew),
		SNp:     bi(&sn),
		NymV1Xp: bi(&nv1.X), NymV1Yp: bi(&nv1.Y), NymV2Xp: bi(&nv2.X), NymV2Yp: bi(&nv2.Y),
		CMp:   bi(&cmNew),
		RtCDL: bi(&root),
		Theta: bigVars(theta),
		USK:   k.USK,
		UPK1X: bi(&k.UPK1.X), UPK1Y: bi(&k.UPK1.Y), UPK2X: bi(&k.UPK2.X), UPK2Y: bi(&k.UPK2.Y),
		AS: attrVars(aS), K: bi(&kk), AP: attrVars(aP),
		NymVo1X: 0, NymVo1Y: 0, NymVo2X: 0, NymVo2Y: 0,
		R:       bi(&r),
		SU:      su,
		Kp:      bi(&kkp),
		SUp:     sup,
		Rp:      bi(&rp),
		PathSib: sibVars,
		PathBit: bitVars,
		Aux:     bigVars(aux),
		fp:      fp,
	}
}

// showWitness is the Threshold convenience used by the basic tests.
func showWitness(t *testing.T, as0 int64) *ShowCircuit {
	aS := randAttrs(showNS)
	aS[0].SetUint64(uint64(as0))
	aP := randAttrs(showNP)
	return coreShow(t, showFP, aS, aP, []*big.Int{big.NewInt(threshT)}, nil)
}

func TestShowValid(t *testing.T) {
	assert := test.NewAssert(t)
	good := showWitness(t, 30)

	badSN := *good
	badSN.SNp = new(big.Int).Add(good.SNp.(*big.Int), big.NewInt(1))
	badCM := *good
	badCM.CMp = new(big.Int).Add(good.CMp.(*big.Int), big.NewInt(1))
	badRoot := *good
	badRoot.RtCDL = new(big.Int).Add(good.RtCDL.(*big.Int), big.NewInt(1))

	assert.CheckCircuit(
		NewShowCircuit(showNS, showNP, showDepth, showFP),
		test.WithValidAssignment(good),
		test.WithInvalidAssignment(&badSN),
		test.WithInvalidAssignment(&badCM),
		test.WithInvalidAssignment(&badRoot),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16),
	)
}

func TestShowPolicyViolation(t *testing.T) {
	assert := test.NewAssert(t)
	bad := showWitness(t, 10) // 10 < 18
	assert.CheckCircuit(
		NewShowCircuit(showNS, showNP, showDepth, showFP),
		test.WithInvalidAssignment(bad),
		test.WithCurves(ecc.BLS12_381),
		test.WithBackends(backend.GROTH16),
	)
}

func TestShowConstraints(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, NewShowCircuit(showNS, showNP, showDepth, showFP))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("R_Show (N_s=%d,N_p=%d,depth=%d,f_p=Threshold): %d constraints", showNS, showNP, showDepth, ccs.GetNbConstraints())
}
