// Package upk implements the Updatable Public Key (UPK) scheme used for ZeroCred
// pseudonyms (manuscript VKeyGen/Mint).
//
//	KeyGen:  upk = (upk_1, upk_2) = (r路G, (r路usk)路G), so upk_2 = usk路upk_1.
//	Nym:     nym = (s路upk_1, s路upk_2).
//
// The in-circuit relations are:
//
//	upk_2 = usk 鈯?upk_1                          (key ownership)
//	nym_1 = s 鈯?upk_1  鈭? nym_2 = s 鈯?upk_2      (pseudonym binds s)
//
// All scalar muls reuse the ec package (native and circuit agree by 搂1b).
package upk

import (
	"crypto/rand"
	"math/big"

	"github.com/consensys/gnark/frontend"
	circuitED "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"zerocred/ec"
)

// Keys holds a user key pair. UPK1/UPK2 satisfy UPK2 = usk路UPK1.
type Keys struct {
	USK  *big.Int
	UPK1 ec.Point
	UPK2 ec.Point
}

// KeyGen samples (usk, r) and returns upk = (r路G, (r路usk)路G).
func KeyGen() (Keys, error) {
	order := ec.Order()
	usk, err := rand.Int(rand.Reader, order)
	if err != nil {
		return Keys{}, err
	}
	r, err := rand.Int(rand.Reader, order)
	if err != nil {
		return Keys{}, err
	}
	upk1 := ec.ScalarMulBaseNative(r)
	rusk := new(big.Int).Mul(r, usk)
	rusk.Mod(rusk, order)
	upk2 := ec.ScalarMulBaseNative(rusk)
	return Keys{USK: usk, UPK1: upk1, UPK2: upk2}, nil
}

// NymNative returns the pseudonym (s路upk_1, s路upk_2).
func NymNative(upk1, upk2 ec.Point, s *big.Int) (ec.Point, ec.Point) {
	return ec.ScalarMulNative(upk1, s), ec.ScalarMulNative(upk2, s)
}

// AssertKeyOwnership constrains upk_2 = usk 鈯?upk_1 in-circuit.
func AssertKeyOwnership(api frontend.API, cv circuitED.Curve, usk frontend.Variable, upk1, upk2 circuitED.Point) {
	got := cv.ScalarMul(upk1, usk)
	api.AssertIsEqual(got.X, upk2.X)
	api.AssertIsEqual(got.Y, upk2.Y)
}

// Nym computes the in-circuit pseudonym (s鈯檜pk_1, s鈯檜pk_2).
func Nym(cv circuitED.Curve, upk1, upk2 circuitED.Point, s frontend.Variable) (circuitED.Point, circuitED.Point) {
	return cv.ScalarMul(upk1, s), cv.ScalarMul(upk2, s)
}
