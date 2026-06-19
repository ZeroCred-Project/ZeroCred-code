package protocol

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"zerocred/commit"
	"zerocred/nullifier"
	"zerocred/policy"
	"zerocred/state"
)

func frU(x uint64) fr.Element {
	var e fr.Element
	e.SetUint64(x)
	return e
}

// TestEndToEnd exercises the full lifecycle KeyGen -> Mint -> Show -> Audit ->
// Update with real Groth16 proofs and the four ledgers (happy path).
func TestEndToEnd(t *testing.T) {
	e, err := Setup(DefaultConfig(policy.Threshold{J: 0}, policy.Add{J: 0}))
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	uk, err := e.KeyGen()
	if err != nil {
		t.Fatalf("user keygen: %v", err)
	}
	ver, err := e.VKeyGen()
	if err != nil {
		t.Fatalf("verifier keygen: %v", err)
	}
	vpk := commit.Nym{P1: ver.UPK1, P2: ver.UPK2}

	var aS [state.Ns]fr.Element
	aS[0] = frU(30) // satisfies Threshold 胃_p = 18
	for i := 1; i < state.Ns; i++ {
		aS[i] = frU(uint64(i))
	}
	var aP [state.Np]fr.Element
	for i := 0; i < state.Np; i++ {
		aP[i] = frU(uint64(100 + i))
	}

	thetaP := []fr.Element{frU(18)}
	thetaA := []fr.Element{frU(100)}

	// ---- Mint ----
	pri, pub, err := e.Mint(uk, aS, aP)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if _, ok := e.Led.cdlIdx[lkey(pub.Cm)]; !ok {
		t.Fatal("Mint: cm not inserted into CDL")
	}

	// ---- Show ----
	pri2, pub2, err := e.Show(pri, pub, vpk, thetaP, nil)
	if err != nil {
		t.Fatalf("Show: %v", err)
	}
	if !e.Led.HasSN(pub2.SN) {
		t.Fatal("Show: sn' not recorded in SNL")
	}
	if _, ok := e.Led.cdlIdx[lkey(pub2.Cm)]; !ok {
		t.Fatal("Show: cm' not inserted into CDL")
	}
	if (pub2.NymV.P1 == state.Point{}) {
		t.Fatal("Show: nym_v' should be a real verifier pseudonym")
	}

	// ---- Audit ----
	aud, err := e.Audit(ver, pub2, thetaA)
	if err != nil {
		t.Fatalf("Audit: %v", err)
	}
	dleaf := nullifier.AdlLeafNative(aud.Delta.R, aud.Delta.Z)
	if _, ok := e.Led.adlIdx[lkey(dleaf)]; !ok {
		t.Fatal("Audit: 未_leaf not inserted into ADL")
	}

	// ---- Update ----
	pri3, pub3, err := e.Update(pri2, pub2, aud, vpk, nil)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !e.Led.HasSN(pub3.SN) {
		t.Fatal("Update: sn'' not recorded in SNL")
	}
	if !e.Led.HasHD(pub3.HD) {
		t.Fatal("Update: hd'' not recorded in HDL")
	}
	if _, ok := e.Led.cdlIdx[lkey(pub3.Cm)]; !ok {
		t.Fatal("Update: cm'' not inserted into CDL")
	}

	// f_a = Add(+100) on a_s[0]: 30 -> 130
	if got := pri3.As[0]; got != frU(130) {
		t.Fatalf("Update: a_s''[0] = %v, want 130", got.String())
	}
	// final verifier pseudonym cleared, s_v reset
	if (pub3.NymV.P1 != state.Point{}) {
		t.Fatal("Update: nym_v'' should be NULL")
	}
	if (pri3.Sv != fr.Element{}) {
		t.Fatal("Update: s_v should be reset to 0")
	}

	// nullifier sets contain exactly the spent serials/handles
	if len(e.Led.SNL) != 2 || len(e.Led.HDL) != 1 {
		t.Fatalf("ledger sizes: SNL=%d HDL=%d, want 2/1", len(e.Led.SNL), len(e.Led.HDL))
	}
	t.Logf("end-to-end OK: CDL=%d leaves, ADL=1, SNL=2, HDL=1", 3)
}

// TestDoubleSpendRejected re-shows an already-spent credential and expects the
// SNL check (ShowVfy) to reject it.
func TestDoubleSpendRejected(t *testing.T) {
	e, err := Setup(DefaultConfig(policy.Threshold{J: 0}, policy.Add{J: 0}))
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	uk, _ := e.KeyGen()
	ver, _ := e.VKeyGen()
	vpk := commit.Nym{P1: ver.UPK1, P2: ver.UPK2}

	var aS [state.Ns]fr.Element
	aS[0] = frU(30)
	var aP [state.Np]fr.Element
	thetaP := []fr.Element{frU(18)}

	pri, pub, err := e.Mint(uk, aS, aP)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if _, _, err := e.Show(pri, pub, vpk, thetaP, nil); err != nil {
		t.Fatalf("first Show: %v", err)
	}
	// Re-show the SAME (pri,pub): sn' is identical (depends on pri.Su), so the
	// SNL check must fire. The proof itself is valid; the ledger rejects it.
	_, _, err = e.Show(pri, pub, vpk, thetaP, nil)
	if err == nil {
		t.Fatal("expected double-spend rejection on re-Show, got nil")
	}
	t.Logf("double-spend correctly rejected: %v", err)
}
