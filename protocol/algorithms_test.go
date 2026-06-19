package protocol

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"zerocred/commit"
	"zerocred/ec"
	"zerocred/nullifier"
	"zerocred/policy"
	"zerocred/schnorr"
	"zerocred/state"
)

// TestAlgorithms exercises every one of the 10 ZeroCred algorithms (plus negative
// cases) in a single ordered pipeline sharing one Setup, and prints the timing
// and size reports. Subtests run sequentially and depend on prior state.
func TestAlgorithms(t *testing.T) {
	e, err := Setup(DefaultConfig(policy.Threshold{J: 0}, policy.Add{J: 0}))
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}

	uk, err := e.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen: %v", err)
	}
	ver, err := e.VKeyGen()
	if err != nil {
		t.Fatalf("VKeyGen: %v", err)
	}

	var (
		vpk    = commit.Nym{P1: ver.UPK1, P2: ver.UPK2}
		thetaP = []fr.Element{frUI(18)}
		thetaA = []fr.Element{frUI(100)}
		aS     [state.Ns]fr.Element
		aP     [state.Np]fr.Element
		pri    state.PriState
		pri2   state.PriState
		pub    state.PubState
		pub2   state.PubState
		pri3   state.PriState
		pub3   state.PubState
		aud    state.AudState
	)
	aS[0] = frUI(30)
	for i := 1; i < state.Ns; i++ {
		aS[i] = frUI(uint64(i))
	}
	for i := 0; i < state.Np; i++ {
		aP[i] = frUI(uint64(100 + i))
	}

	t.Run("Setup", func(t *testing.T) {
		for _, name := range []string{"Mint", "Show", "Update"} {
			tm := e.Timings[name]
			if tm == nil || tm.Constraints == 0 {
				t.Fatalf("relation %s: no constraints recorded", name)
			}
		}
		if e.mintVK == nil || e.showVK == nil || e.updateVK == nil {
			t.Fatal("verifying keys not generated")
		}
		if e.Led.CDL == nil || e.Led.ADL == nil {
			t.Fatal("ledgers not initialized")
		}
	})

	t.Run("KeyGen", func(t *testing.T) {
		// upk_2 = usk 路 upk_1
		got := ec.ScalarMulNative(uk.UPK1, uk.USK)
		if !got.Equal(&uk.UPK2) {
			t.Fatal("user key relation upk_2 = usk路upk_1 violated")
		}
	})

	t.Run("VKeyGen", func(t *testing.T) {
		got := ec.ScalarMulNative(ver.UPK1, ver.USK)
		if !got.Equal(&ver.UPK2) {
			t.Fatal("verifier key relation vpk_2 = vsk路vpk_1 violated")
		}
	})

	t.Run("Mint+MintVfy", func(t *testing.T) {
		pri, pub, err = e.Mint(uk, aS, aP)
		if err != nil {
			t.Fatalf("Mint: %v", err)
		}
		if pub.Pi == nil {
			t.Fatal("Mint: missing proof 蟺")
		}
		if _, ok := e.Led.cdlIdx[lkey(pub.Cm)]; !ok {
			t.Fatal("MintVfy: cm not inserted into CDL")
		}
	})

	t.Run("Show+ShowVfy", func(t *testing.T) {
		pri2, pub2, err = e.Show(pri, pub, vpk, thetaP, nil)
		if err != nil {
			t.Fatalf("Show: %v", err)
		}
		if !e.Led.HasSN(pub2.SN) {
			t.Fatal("ShowVfy: sn' not in SNL")
		}
		if _, ok := e.Led.cdlIdx[lkey(pub2.Cm)]; !ok {
			t.Fatal("ShowVfy: cm' not in CDL")
		}
		if (pub2.NymV.P1 == state.Point{}) {
			t.Fatal("Show: nym_v' must be a real verifier pseudonym")
		}
	})

	t.Run("Audit+AudVfy", func(t *testing.T) {
		aud, err = e.Audit(ver, pub2, thetaA)
		if err != nil {
			t.Fatalf("Audit: %v", err)
		}
		// the verifier's authorization must verify natively
		sig := schnorr.Sig{R: aud.Delta.R, Z: bigOf(aud.Delta.Z)}
		if !schnorr.VerifyNative(sig, pub2.NymV.P1, pub2.NymV.P2, thetaA) {
			t.Fatal("AudVfy: Schnorr authorization does not verify")
		}
		dleaf := nullifier.AdlLeafNative(aud.Delta.R, aud.Delta.Z)
		if _, ok := e.Led.adlIdx[lkey(dleaf)]; !ok {
			t.Fatal("AudVfy: 未_leaf not inserted into ADL")
		}
	})

	t.Run("AudVfy_WrongKey", func(t *testing.T) {
		bad, err := e.VKeyGen()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Audit(bad, pub2, thetaA); err == nil {
			t.Fatal("expected AudVfy to reject a signature from the wrong vsk")
		}
	})

	t.Run("Update+UpdVfy", func(t *testing.T) {
		pri3, pub3, err = e.Update(pri2, pub2, aud, vpk, nil)
		if err != nil {
			t.Fatalf("Update: %v", err)
		}
		if !e.Led.HasSN(pub3.SN) || !e.Led.HasHD(pub3.HD) {
			t.Fatal("UpdVfy: sn''/hd'' not recorded")
		}
		if pri3.As[0] != frUI(130) { // Add(+100) on 30
			t.Fatalf("Update: a_s''[0] = %s, want 130", pri3.As[0].String())
		}
		if (pub3.NymV.P1 != state.Point{}) {
			t.Fatal("Update: nym_v'' must be NULL")
		}
	})

	t.Run("UpdVfy_ForgedAudit", func(t *testing.T) {
		forged := aud
		var one fr.Element
		one.SetOne()
		forged.Delta.Z.Add(&forged.Delta.Z, &one) // tamper z_a
		if _, _, err := e.Update(pri2, pub2, forged, vpk, nil); err == nil {
			t.Fatal("expected Update to reject a forged audit authorization")
		}
	})

	t.Run("Sizes", func(t *testing.T) {
		if got := scalarBytes(); got != 32 {
			t.Fatalf("scalar size = %d, want 32", got)
		}
		if pointBytes() <= 0 {
			t.Fatal("point size must be positive")
		}
		if pub2.Pi == nil || wtSize(pub2.Pi) <= 0 {
			t.Fatal("proof size must be positive")
		}
		if priStateBytes(pri2) <= 0 || pubStateBytes(pub2) <= 0 || audStateBytes(aud) <= 0 {
			t.Fatal("state sizes must be positive")
		}
		t.Log("\n" + e.SizeReport(pri2, pub2, aud))
	})

	t.Run("Report", func(t *testing.T) {
		t.Log("\n" + e.Report())
	})
}

func frUI(x uint64) fr.Element {
	var e fr.Element
	e.SetUint64(x)
	return e
}
