// Package protocol is the native end-to-end orchestration of ZeroCred:
// KeyGen -> Mint -> Show -> Audit -> Update, threading PriState/PubState/AudState
// and the four ledgers (CDL/ADL/SNL/HDL), and generating + verifying the three
// Groth16 proofs in sequence.
//
// Each transition method does BOTH the prover work (build witness, prove) and
// the verifier work (verify proof, run the *Vfy nullifier/ledger updates of 搂9),
// since the happy-path harness exercises both sides.
package protocol

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"math/big"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"zerocred/circuits"
	"zerocred/commit"
	"zerocred/ec"
	"zerocred/nullifier"
	"zerocred/policy"
	"zerocred/schnorr"
	"zerocred/state"
	"zerocred/upk"
)

// DefaultMerkleDepth is the default Merkle depth for CDL/ADL.
const DefaultMerkleDepth = 32

// Config holds every tunable system parameter, gathered in one place so they are
// all fixed at Setup time (manuscript Setup(1^位)鈫抪p). Ns/Np are part of the
// circuit identity and MUST match the compile-time state.Ns/state.Np (the state
// structs use fixed-size arrays); MerkleDepth, FP and FA are freely selectable.
//
// Note: the attribute bit-width is the compile-time security parameter
// policy.AttrBits (= 64) and is shared by all comparators; it is not per-Setup.
type Config struct {
	Ns          int       // private attribute count (must equal state.Ns)
	Np          int       // public attribute count (must equal state.Np)
	MerkleDepth int       // CDL/ADL tree depth (capacity 2^MerkleDepth)
	FP          policy.FP // presentation policy module (defines R_Show's f_p)
	FA          policy.FA // update policy module (defines R_Update's f_a)
}

// DefaultConfig returns the standard configuration for the given policy modules:
// Ns/Np from the state package and MerkleDepth = DefaultMerkleDepth.
func DefaultConfig(fp policy.FP, fa policy.FA) Config {
	return Config{
		Ns:          state.Ns,
		Np:          state.Np,
		MerkleDepth: DefaultMerkleDepth,
		FP:          fp,
		FA:          fa,
	}
}

// Timing collects per-relation benchmark metrics, captured during Setup (compile,
// setup, constraints) and during the first Prove/Verify of that relation.
type Timing struct {
	Constraints int
	Compile     time.Duration
	Setup       time.Duration
	Prove       time.Duration
	Verify      time.Duration
	ProofBytes  int
}

// Engine is the materialized system parameters pp: the compiled relations +
// Groth16 CRS (pp_ZKP) for the configured (f_p, f_a), the chosen sizes, and the
// initialized ledgers CDL/ADL/SNL/HDL.
type Engine struct {
	Cfg Config

	mintCCS, showCCS, updateCCS constraint.ConstraintSystem
	mintPK, showPK, updatePK    groth16.ProvingKey
	mintVK, showVK, updateVK    groth16.VerifyingKey

	Led *Ledgers

	// Timings["Mint"|"Show"|"Update"] per-relation circuit metrics (see Report).
	Timings map[string]*Timing
	// Algo wall-clock per protocol algorithm, keyed by the manuscript names
	// (Setup, KeyGen, VKeyGen, Mint, MintVfy, Show, ShowVfy, Audit, AudVfy,
	// Update, UpdVfy). The *Vfy entries are the verifier-side cost.
	Algo map[string]time.Duration

	// AvgIters is the number of repetitions over which every timed operation
	// (Groth16 prove/verify and the native KeyGen/Audit math) is averaged, to
	// suppress single-shot measurement noise. Defaults to 1; set to e.g. 50 for
	// the reported benchmarks. Constraints/compile/setup are one-time and are not
	// repeated. Recorded prove/verify and per-algorithm times are per-run means.
	AvgIters int
}

func (e *Engine) recordAlgo(name string, d time.Duration) { e.Algo[name] = d }

// iters returns the averaging repetition count (>= 1).
func (e *Engine) iters() int {
	if e.AvgIters > 1 {
		return e.AvgIters
	}
	return 1
}

// Setup is the manuscript's Setup(1^位)鈫抪p. It validates the configuration,
// compiles R_Mint/R_Show/R_Update for the chosen sizes and policies, runs the
// (per-relation) Groth16 trusted setup to produce the CRS, and initializes the
// four ledgers. Expensive; run once per process.
func Setup(cfg Config) (*Engine, error) {
	if cfg.Ns != state.Ns || cfg.Np != state.Np {
		return nil, fmt.Errorf("setup: Ns/Np = %d/%d must match compile-time state.Ns/state.Np = %d/%d",
			cfg.Ns, cfg.Np, state.Ns, state.Np)
	}
	if cfg.MerkleDepth <= 0 {
		return nil, fmt.Errorf("setup: MerkleDepth must be positive, got %d", cfg.MerkleDepth)
	}
	if cfg.FP == nil || cfg.FA == nil {
		return nil, fmt.Errorf("setup: FP and FA policy modules must be set")
	}

	tSetup := time.Now()
	e := &Engine{Cfg: cfg, Led: NewLedgers(cfg.MerkleDepth), Timings: map[string]*Timing{}, Algo: map[string]time.Duration{}, AvgIters: 1}
	var err error

	compile := func(name string, c frontend.Circuit) (constraint.ConstraintSystem, groth16.ProvingKey, groth16.VerifyingKey, error) {
		t0 := time.Now()
		ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, c)
		if err != nil {
			return nil, nil, nil, err
		}
		tm := &Timing{Constraints: ccs.GetNbConstraints(), Compile: time.Since(t0)}
		t1 := time.Now()
		pk, vk, err := groth16.Setup(ccs)
		tm.Setup = time.Since(t1)
		e.Timings[name] = tm
		return ccs, pk, vk, err
	}

	if e.mintCCS, e.mintPK, e.mintVK, err = compile("Mint", circuits.NewMintCircuit(cfg.Ns)); err != nil {
		return nil, fmt.Errorf("mint setup: %w", err)
	}
	if e.showCCS, e.showPK, e.showVK, err = compile("Show", circuits.NewShowCircuit(cfg.Ns, cfg.Np, cfg.MerkleDepth, cfg.FP)); err != nil {
		return nil, fmt.Errorf("show setup: %w", err)
	}
	if e.updateCCS, e.updatePK, e.updateVK, err = compile("Update", circuits.NewUpdateCircuit(cfg.Ns, cfg.Np, cfg.MerkleDepth, cfg.FA)); err != nil {
		return nil, fmt.Errorf("update setup: %w", err)
	}
	e.recordAlgo("Setup", time.Since(tSetup))
	return e, nil
}

// prove builds the witness and produces the proof, recording prove time and
// proof size into Timings[name]. It also returns the public witness for verify.
func (e *Engine) prove(name string, ccs constraint.ConstraintSystem, pk groth16.ProvingKey, assignment frontend.Circuit) (groth16.Proof, witness.Witness, error) {
	w, err := frontend.NewWitness(assignment, ecc.BLS12_381.ScalarField())
	if err != nil {
		return nil, nil, err
	}
	iters := e.iters()
	var proof groth16.Proof
	var total time.Duration
	for i := 0; i < iters; i++ {
		t0 := time.Now()
		proof, err = groth16.Prove(ccs, pk, w)
		total += time.Since(t0)
		if err != nil {
			return nil, nil, err
		}
	}
	dProve := total / time.Duration(iters)
	var buf bytes.Buffer
	if _, err := proof.WriteTo(&buf); err != nil {
		return nil, nil, err
	}
	if tm := e.Timings[name]; tm != nil {
		tm.Prove, tm.ProofBytes = dProve, buf.Len()
	}
	pub, err := w.Public()
	if err != nil {
		return nil, nil, err
	}
	return proof, pub, nil
}

// verify is the 搂9 proof check (the *Vfy proof-verification step), recording
// verify time into Timings[name].
func (e *Engine) verify(name string, vk groth16.VerifyingKey, proof groth16.Proof, pub witness.Witness) error {
	iters := e.iters()
	var total time.Duration
	var err error
	for i := 0; i < iters; i++ {
		t0 := time.Now()
		err = groth16.Verify(proof, vk, pub)
		total += time.Since(t0)
		if err != nil {
			return err
		}
	}
	if tm := e.Timings[name]; tm != nil {
		tm.Verify = total / time.Duration(iters)
	}
	return err
}

// Report renders the collected per-relation benchmark metrics as a table.
// Prove/Verify columns are populated only after each relation has run at least
// once (e.g. via a full Mint/Show/Update pass); "-" means not yet exercised.
// fmtDur formats a duration for the reports: seconds (2 decimals) when >= 1s,
// otherwise milliseconds with 2 decimals 鈥?so sub-millisecond timings show as
// e.g. "0.52ms" instead of collapsing to "0s".
func fmtDur(d time.Duration) string {
	if d >= time.Second {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	return fmt.Sprintf("%.2fms", float64(d.Microseconds())/1000.0)
}

func (e *Engine) Report() string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "ZeroCred benchmark (N_s=%d, N_p=%d, depth=%d, f_p=%T, f_a=%T)\n",
		e.Cfg.Ns, e.Cfg.Np, e.Cfg.MerkleDepth, e.Cfg.FP, e.Cfg.FA)
	fmt.Fprintf(&b, "%-8s | %11s | %10s | %10s | %10s | %10s | %10s\n",
		"relation", "constraints", "compile", "setup", "prove", "verify", "proof")
	fmt.Fprintln(&b, "---------+-------------+------------+------------+------------+------------+-----------")
	for _, name := range []string{"Mint", "Show", "Update"} {
		tm := e.Timings[name]
		if tm == nil {
			continue
		}
		// Prove/Verify are only meaningful once the relation has been run, which
		// is exactly when a proof was produced (ProofBytes > 0).
		ran := tm.ProofBytes > 0
		prove, verify, proof := "-", "-", "-"
		if ran {
			prove = fmtDur(tm.Prove)
			verify = fmtDur(tm.Verify)
			proof = fmt.Sprintf("%dB", tm.ProofBytes)
		}
		fmt.Fprintf(&b, "%-8s | %11d | %10s | %10s | %10s | %10s | %10s\n",
			name, tm.Constraints, fmtDur(tm.Compile), fmtDur(tm.Setup), prove, verify, proof)
	}

	// Per-algorithm wall-clock (all 10 manuscript algorithms). The *Vfy rows are
	// the verifier/chain-side cost; KeyGen/VKeyGen and Audit are non-ZKP.
	fmt.Fprintln(&b, "\nPer-algorithm wall-clock (prover/signer vs verifier side):")
	fmt.Fprintf(&b, "%-9s | %12s\n", "algorithm", "time")
	fmt.Fprintln(&b, "----------+-------------")
	algoOrder := []string{"Setup", "KeyGen", "VKeyGen", "Mint", "MintVfy", "Show", "ShowVfy", "Audit", "AudVfy", "Update", "UpdVfy"}
	for _, name := range algoOrder {
		d, ok := e.Algo[name]
		if !ok {
			fmt.Fprintf(&b, "%-9s | %12s\n", name, "-")
			continue
		}
		fmt.Fprintf(&b, "%-9s | %12s\n", name, fmtDur(d))
	}
	return b.String()
}

// ---- conversions ----

func bigOf(e fr.Element) *big.Int  { var b big.Int; e.BigInt(&b); return &b }
func sBig(s state.Scalar) *big.Int { return bigOf(s) }
func frOf(b *big.Int) fr.Element   { var e fr.Element; e.SetBigInt(b); return e }

func randScalar() (*big.Int, error) { return rand.Int(rand.Reader, ec.Order()) }
func randFr() fr.Element            { var e fr.Element; e.SetRandom(); return e }

func frVars(a []fr.Element) []frontend.Variable {
	v := make([]frontend.Variable, len(a))
	for i := range a {
		v[i] = bigOf(a[i])
	}
	return v
}

func sibVars(s []fr.Element) []frontend.Variable {
	v := make([]frontend.Variable, len(s))
	for i := range s {
		v[i] = bigOf(s[i])
	}
	return v
}

func bitVars(b []bool) []frontend.Variable {
	v := make([]frontend.Variable, len(b))
	for i := range b {
		if b[i] {
			v[i] = 1
		} else {
			v[i] = 0
		}
	}
	return v
}

func toBigs(a []fr.Element) []*big.Int {
	o := make([]*big.Int, len(a))
	for i := range a {
		o[i] = bigOf(a[i])
	}
	return o
}

func frArr(b []*big.Int) []fr.Element {
	o := make([]fr.Element, len(b))
	for i := range b {
		o[i].SetBigInt(b[i])
	}
	return o
}

// KeyGen returns a fresh user key pair (the NYM.KeyGen the manuscript runs
// inside Mint, exposed here so the caller can hold usk).
func (e *Engine) KeyGen() (upk.Keys, error) {
	iters := e.iters()
	var k upk.Keys
	var err error
	t0 := time.Now()
	for i := 0; i < iters; i++ {
		if k, err = upk.KeyGen(); err != nil {
			return k, err
		}
	}
	e.recordAlgo("KeyGen", time.Since(t0)/time.Duration(iters))
	return k, err
}

// VKeyGen is the manuscript's VKeyGen(pp)鈫?vsk,vpk): a verifier key pair. It is
// the same NYM.KeyGen as the user's; the returned Keys carry vsk = USK and
// vpk = (UPK1, UPK2).
func (e *Engine) VKeyGen() (upk.Keys, error) {
	iters := e.iters()
	var k upk.Keys
	var err error
	t0 := time.Now()
	for i := 0; i < iters; i++ {
		if k, err = upk.KeyGen(); err != nil {
			return k, err
		}
	}
	e.recordAlgo("VKeyGen", time.Since(t0)/time.Duration(iters))
	return k, err
}

// Mint issues a credential for private attributes a_s and public attributes a_p.
// It proves R_Mint, then runs MintVfy (compute cm with NULL nym_v, insert CDL).
func (e *Engine) Mint(uk upk.Keys, aS [state.Ns]state.Scalar, aP [state.Np]state.Scalar) (state.PriState, state.PubState, error) {
	tp := time.Now()
	su, err := randScalar()
	if err != nil {
		return state.PriState{}, state.PubState{}, err
	}
	k := randFr()
	n1, n2 := upk.NymNative(uk.UPK1, uk.UPK2, su)
	cmS := commit.CmSNative(commit.Nym{P1: n1, P2: n2}, aS[:], k)

	asg := &circuits.MintCircuit{
		NymU1X: bigOf(n1.X), NymU1Y: bigOf(n1.Y), NymU2X: bigOf(n2.X), NymU2Y: bigOf(n2.Y),
		CmS:   bigOf(cmS),
		USK:   uk.USK,
		UPK1X: bigOf(uk.UPK1.X), UPK1Y: bigOf(uk.UPK1.Y), UPK2X: bigOf(uk.UPK2.X), UPK2Y: bigOf(uk.UPK2.Y),
		SU: su,
		AS: frVars(aS[:]),
		K:  bigOf(k),
	}
	tNative := time.Since(tp)
	pi, pubw, err := e.prove("Mint", e.mintCCS, e.mintPK, asg)
	if err != nil {
		return state.PriState{}, state.PubState{}, fmt.Errorf("mint prove: %w", err)
	}
	e.recordAlgo("Mint", tNative+e.Timings["Mint"].Prove)

	// MintVfy: verify 蟺, then issuer assigns a_p, samples r, computes cm, CDL insert.
	if err := e.verify("Mint", e.mintVK, pi, pubw); err != nil {
		return state.PriState{}, state.PubState{}, fmt.Errorf("mintvfy verify: %w", err)
	}
	tv := time.Now()
	r := randFr()
	cm := commit.CmNative(cmS, aP[:], commit.NullNym(), r)
	e.Led.InsertCDL(cm)
	e.recordAlgo("MintVfy", e.Timings["Mint"].Verify+time.Since(tv))

	pri := state.PriState{
		USK: frOf(uk.USK),
		UPK: commit.Nym{P1: uk.UPK1, P2: uk.UPK2},
		As:  aS,
		K:   k,
		Su:  frOf(su),
		// Sv = 0
	}
	pub := state.PubState{
		NymU: commit.Nym{P1: n1, P2: n2},
		CmS:  cmS,
		Ap:   aP,
		Cm:   cm,
		R:    r,
		Pi:   pi,
		// SN, F, NymV, HD sentinel
	}
	return pri, pub, nil
}

// Show presents the credential under presentation policy 胃_p to verifier vpk.
// It proves R_Show then runs ShowVfy (reject if sn' seen, else add sn', insert cm').
func (e *Engine) Show(pri state.PriState, pub state.PubState, vpk commit.Nym, thetaP, auxP []fr.Element) (state.PriState, state.PubState, error) {
	tp := time.Now()
	upk1, upk2 := pri.UPK.P1, pri.UPK.P2

	sup, err := randScalar()
	if err != nil {
		return state.PriState{}, state.PubState{}, err
	}
	svp, err := randScalar()
	if err != nil {
		return state.PriState{}, state.PubState{}, err
	}
	kp := randFr()
	rp := randFr()

	nn1, nn2 := upk.NymNative(upk1, upk2, sup)
	nv1, nv2 := upk.NymNative(vpk.P1, vpk.P2, svp)
	cmSnew := commit.CmSNative(commit.Nym{P1: nn1, P2: nn2}, pri.As[:], kp)
	cmNew := commit.CmNative(cmSnew, pub.Ap[:], commit.Nym{P1: nv1, P2: nv2}, rp)
	sn := nullifier.SnNative(upk1, upk2, pri.Su)

	root, sibs, bits := e.Led.CDLPath(pub.Cm)

	asg := &circuits.ShowCircuit{
		NymU1Xp: bigOf(nn1.X), NymU1Yp: bigOf(nn1.Y), NymU2Xp: bigOf(nn2.X), NymU2Yp: bigOf(nn2.Y),
		CmSp:    bigOf(cmSnew),
		SNp:     bigOf(sn),
		NymV1Xp: bigOf(nv1.X), NymV1Yp: bigOf(nv1.Y), NymV2Xp: bigOf(nv2.X), NymV2Yp: bigOf(nv2.Y),
		CMp:   bigOf(cmNew),
		RtCDL: bigOf(root),
		Theta: frVars(thetaP),
		USK:   sBig(pri.USK),
		UPK1X: bigOf(upk1.X), UPK1Y: bigOf(upk1.Y), UPK2X: bigOf(upk2.X), UPK2Y: bigOf(upk2.Y),
		AS: frVars(pri.As[:]), K: bigOf(pri.K), AP: frVars(pub.Ap[:]),
		NymVo1X: bigOf(pub.NymV.P1.X), NymVo1Y: bigOf(pub.NymV.P1.Y),
		NymVo2X: bigOf(pub.NymV.P2.X), NymVo2Y: bigOf(pub.NymV.P2.Y),
		R:       bigOf(pub.R),
		SU:      sBig(pri.Su),
		Kp:      bigOf(kp),
		SUp:     sup,
		Rp:      bigOf(rp),
		PathSib: sibVars(sibs),
		PathBit: bitVars(bits),
		Aux:     frVars(auxP),
	}
	tNative := time.Since(tp)
	pi, pubw, err := e.prove("Show", e.showCCS, e.showPK, asg)
	if err != nil {
		return state.PriState{}, state.PubState{}, fmt.Errorf("show prove: %w", err)
	}
	e.recordAlgo("Show", tNative+e.Timings["Show"].Prove)

	// ShowVfy: verify 蟺', reject if sn' seen, else add sn' + insert cm'.
	if err := e.verify("Show", e.showVK, pi, pubw); err != nil {
		return state.PriState{}, state.PubState{}, fmt.Errorf("showvfy verify: %w", err)
	}
	tv := time.Now()
	if e.Led.HasSN(sn) {
		return state.PriState{}, state.PubState{}, fmt.Errorf("show: sn' already spent (double-spend)")
	}
	e.Led.AddSN(sn)
	e.Led.InsertCDL(cmNew)
	e.recordAlgo("ShowVfy", e.Timings["Show"].Verify+time.Since(tv))

	priN := pri // copy a_s, usk, upk
	priN.K = kp
	priN.Su = frOf(sup)
	priN.Sv = frOf(svp)

	pubN := state.PubState{
		NymU: commit.Nym{P1: nn1, P2: nn2},
		SN:   sn,
		CmS:  cmSnew,
		Ap:   pub.Ap,
		Cm:   cmNew,
		R:    rp,
		F:    append([]fr.Element(nil), thetaP...),
		NymV: commit.Nym{P1: nv1, P2: nv2},
		Pi:   pi,
		// HD = 0
	}
	return priN, pubN, nil
}

// Audit produces (and verifies) the verifier's authorization 未 over 胃_a, then
// inserts 未_leaf into the ADL (AudVfy).
func (e *Engine) Audit(ver upk.Keys, pub state.PubState, thetaA []fr.Element) (state.AudState, error) {
	nv1, nv2 := pub.NymV.P1, pub.NymV.P2

	iters := e.iters()
	var sig schnorr.Sig
	var err error
	tp := time.Now()
	for i := 0; i < iters; i++ {
		if sig, err = schnorr.Sign(ver.USK, nv1, nv2, thetaA); err != nil {
			return state.AudState{}, err
		}
	}
	e.recordAlgo("Audit", time.Since(tp)/time.Duration(iters))

	// AudVfy: verify the Schnorr authorization, then insert 未_leaf into ADL.
	tv := time.Now()
	for i := 0; i < iters; i++ {
		if !schnorr.VerifyNative(sig, nv1, nv2, thetaA) {
			return state.AudState{}, fmt.Errorf("audvfy: Schnorr verification failed")
		}
	}
	dVerify := time.Since(tv) / time.Duration(iters)
	tvn := time.Now()
	za := frOf(sig.Z)
	delta := nullifier.AdlLeafNative(sig.R, za)
	e.Led.InsertADL(delta)
	e.recordAlgo("AudVfy", dVerify+time.Since(tvn))

	return state.AudState{
		NymV:  pub.NymV,
		Fa:    append([]fr.Element(nil), thetaA...),
		Delta: state.Delta{R: sig.R, Z: za},
	}, nil
}

// Update spends the shown credential under audit 未 and update policy f_a (胃_a),
// proving R_Update then running UpdVfy (reject if sn鈥?hd鈥?seen; else add both,
// insert cm鈥?. The new attributes a_s鈥?are computed natively via f_a.
func (e *Engine) Update(pri state.PriState, pub state.PubState, aud state.AudState, vpk commit.Nym, auxA []fr.Element) (state.PriState, state.PubState, error) {
	tp := time.Now()
	upk1, upk2 := pri.UPK.P1, pri.UPK.P2
	thetaA := aud.Fa

	supp, err := randScalar()
	if err != nil {
		return state.PriState{}, state.PubState{}, err
	}
	kpp := randFr()
	rpp := randFr()

	aSppB, aPppB := e.Cfg.FA.EvalNative(toBigs(pri.As[:]), toBigs(pub.Ap[:]), toBigs(thetaA), toBigs(auxA))
	aSpp := frArr(aSppB)
	aPpp := frArr(aPppB)

	nw1, nw2 := upk.NymNative(upk1, upk2, supp)
	cmSpp := commit.CmSNative(commit.Nym{P1: nw1, P2: nw2}, aSpp, kpp)
	cmPP := commit.CmNative(cmSpp, aPpp, commit.NullNym(), rpp)
	sn := nullifier.SnNative(upk1, upk2, pri.Su)
	hd := nullifier.HdNative(vpk.P1, vpk.P2, pri.Sv)

	rootC, sibC, bitC := e.Led.CDLPath(pub.Cm)
	delta := nullifier.AdlLeafNative(aud.Delta.R, aud.Delta.Z)
	rootA, sibD, bitD := e.Led.ADLPath(delta)

	nv1, nv2 := pub.NymV.P1, pub.NymV.P2

	asg := &circuits.UpdateCircuit{
		NymU1Xpp: bigOf(nw1.X), NymU1Ypp: bigOf(nw1.Y), NymU2Xpp: bigOf(nw2.X), NymU2Ypp: bigOf(nw2.Y),
		CmSpp: bigOf(cmSpp),
		SNpp:  bigOf(sn),
		HDpp:  bigOf(hd),
		CMpp:  bigOf(cmPP),
		RtCDL: bigOf(rootC),
		RtADL: bigOf(rootA),
		VPK1X: bigOf(vpk.P1.X), VPK1Y: bigOf(vpk.P1.Y), VPK2X: bigOf(vpk.P2.X), VPK2Y: bigOf(vpk.P2.Y),
		NymV1Xp: bigOf(nv1.X), NymV1Yp: bigOf(nv1.Y), NymV2Xp: bigOf(nv2.X), NymV2Yp: bigOf(nv2.Y),
		Theta: frVars(thetaA),
		USK:   sBig(pri.USK),
		UPK1X: bigOf(upk1.X), UPK1Y: bigOf(upk1.Y), UPK2X: bigOf(upk2.X), UPK2Y: bigOf(upk2.Y),
		ASp: frVars(pri.As[:]), Kp: bigOf(pri.K), APp: frVars(pub.Ap[:]), Rp: bigOf(pub.R),
		SUp: sBig(pri.Su), SVp: sBig(pri.Sv), Kpp: bigOf(kpp), SUpp: supp, Rpp: bigOf(rpp),
		Ra1X: bigOf(aud.Delta.R.X), Ra1Y: bigOf(aud.Delta.R.Y), ZA: sBig(aud.Delta.Z),
		PathCmSib: sibVars(sibC), PathCmBit: bitVars(bitC),
		PathDeltaSib: sibVars(sibD), PathDeltaBit: bitVars(bitD),
		AuxA: frVars(auxA),
	}
	tNative := time.Since(tp)
	pi, pubw, err := e.prove("Update", e.updateCCS, e.updatePK, asg)
	if err != nil {
		return state.PriState{}, state.PubState{}, fmt.Errorf("update prove: %w", err)
	}
	e.recordAlgo("Update", tNative+e.Timings["Update"].Prove)

	// UpdVfy: verify 蟺'', reject if sn''/hd'' seen, else add both + insert cm''.
	if err := e.verify("Update", e.updateVK, pi, pubw); err != nil {
		return state.PriState{}, state.PubState{}, fmt.Errorf("updvfy verify: %w", err)
	}
	tv := time.Now()
	if e.Led.HasSN(sn) {
		return state.PriState{}, state.PubState{}, fmt.Errorf("update: sn'' already spent")
	}
	if e.Led.HasHD(hd) {
		return state.PriState{}, state.PubState{}, fmt.Errorf("update: hd'' already used")
	}
	e.Led.AddSN(sn)
	e.Led.AddHD(hd)
	e.Led.InsertCDL(cmPP)
	e.recordAlgo("UpdVfy", e.Timings["Update"].Verify+time.Since(tv))

	priN := pri
	copy(priN.As[:], aSpp)
	priN.K = kpp
	priN.Su = frOf(supp)
	priN.Sv = fr.Element{} // reset to 0

	pubN := state.PubState{
		NymU: commit.Nym{P1: nw1, P2: nw2},
		SN:   sn,
		CmS:  cmSpp,
		Ap:   pub.Ap, // overwritten below from aPpp
		Cm:   cmPP,
		R:    rpp,
		F:    nil, // f_a is hidden, do not include Theta in PubState
		HD:   hd,
		Pi:   pi,
		// NymV = ((0,0),(0,0))
	}
	copy(pubN.Ap[:], aPpp)
	return priN, pubN, nil
}
