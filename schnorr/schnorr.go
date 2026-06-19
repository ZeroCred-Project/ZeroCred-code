// Package schnorr implements the ZeroCred audit-authorization signature
// (manuscript Audit/AudVfy).
//
// It is a Schnorr-style signature whose base point is nym_{v,1}' (NOT G) and
// whose challenge is a Poseidon hash. Verification (native and in-circuit):
//
//	z_a 路 nym_{v,1}' = R_a + c_a 路 nym_{v,2}'
//
// where, with nym_v' = (nym_{v,1}', nym_{v,2}') = (s_v'路vpk_1, s_v'路vpk_2) and
// vpk_2 = vsk路vpk_1, we have nym_{v,2}' = vsk路nym_{v,1}'. The signer (verifier)
// knows vsk and sets R_a = r_a路nym_{v,1}', z_a = r_a + c_a路vsk (mod 鈩?.
//
// Challenge (matches manuscript): c_a = Poseidon(DS_CA, R_a, nym_{v,1}', nym_{v,2}', 胃_a),
// i.e. it absorbs all 6 point coordinates plus the policy block 胃_a. The F_r
// digest is reduced to a Jubjub scalar by taking its low ScalarBits bits; native
// and circuit MUST use the identical reduction.
package schnorr

import (
	"crypto/rand"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"
	circuitED "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"zerocred/ec"
	"zerocred/poseidon"
)

// ScalarBits is the Jubjub scalar bit length used to reduce the F_r challenge.
const ScalarBits = 252

var twoToScalarBits = new(big.Int).Lsh(big.NewInt(1), ScalarBits)

// Sig is a Schnorr audit authorization 未 = (R_a, z_a).
type Sig struct {
	R ec.Point
	Z *big.Int
}

func challengePreimage(Ra, nymV1, nymV2 ec.Point, theta []fr.Element) []fr.Element {
	pre := make([]fr.Element, 0, 6+len(theta))
	pre = append(pre, Ra.X, Ra.Y, nymV1.X, nymV1.Y, nymV2.X, nymV2.Y)
	pre = append(pre, theta...)
	return pre
}

// ChallengeNative computes c_a reduced to a Jubjub scalar (low ScalarBits bits).
func ChallengeNative(Ra, nymV1, nymV2 ec.Point, theta []fr.Element) *big.Int {
	digest := poseidon.HashWithDomainNative(poseidon.DS_CA, challengePreimage(Ra, nymV1, nymV2, theta)...)
	var ci big.Int
	digest.BigInt(&ci)
	return ci.Mod(&ci, twoToScalarBits)
}

// Sign produces an audit authorization over (nym_{v,1}', nym_{v,2}', 胃_a) using vsk.
func Sign(vsk *big.Int, nymV1, nymV2 ec.Point, theta []fr.Element) (Sig, error) {
	order := ec.Order()
	ra, err := rand.Int(rand.Reader, order)
	if err != nil {
		return Sig{}, err
	}
	Ra := ec.ScalarMulNative(nymV1, ra)
	ca := ChallengeNative(Ra, nymV1, nymV2, theta)
	z := new(big.Int).Mul(ca, vsk)
	z.Add(z, ra)
	z.Mod(z, order)
	return Sig{R: Ra, Z: z}, nil
}

// VerifyNative checks z_a路nym_{v,1}' == R_a + c_a路nym_{v,2}'.
func VerifyNative(sig Sig, nymV1, nymV2 ec.Point, theta []fr.Element) bool {
	ca := ChallengeNative(sig.R, nymV1, nymV2, theta)
	lhs := ec.ScalarMulNative(nymV1, sig.Z)
	caN2 := ec.ScalarMulNative(nymV2, ca)
	var rhs ec.Point
	rhs.Add(&sig.R, &caN2)
	return lhs.Equal(&rhs)
}

// reduceToScalar recomputes the low-ScalarBits representative of v in-circuit.
func reduceToScalar(api frontend.API, v frontend.Variable) frontend.Variable {
	bits := api.ToBinary(v)
	return api.FromBinary(bits[:ScalarBits]...)
}

// AssertValid constrains the Schnorr verification equation in-circuit.
// theta are the policy-block field elements absorbed into the challenge.
func AssertValid(api frontend.API, cv circuitED.Curve, Ra, nymV1, nymV2 circuitED.Point, z frontend.Variable, theta []frontend.Variable) error {
	pre := make([]frontend.Variable, 0, 6+len(theta))
	pre = append(pre, Ra.X, Ra.Y, nymV1.X, nymV1.Y, nymV2.X, nymV2.Y)
	pre = append(pre, theta...)
	caFull, err := poseidon.HashWithDomainCircuit(api, poseidon.DS_CA, pre...)
	if err != nil {
		return err
	}
	ca := reduceToScalar(api, caFull)

	lhs := cv.ScalarMul(nymV1, z)
	caN2 := cv.ScalarMul(nymV2, ca)
	rhs := cv.Add(Ra, caN2)
	api.AssertIsEqual(lhs.X, rhs.X)
	api.AssertIsEqual(lhs.Y, rhs.Y)
	return nil
}
