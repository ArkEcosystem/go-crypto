// This file is part of Ark Go Crypto.
//
// (c) Ark Ecosystem <info@ark.io>
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

package crypto

import (
	"crypto/sha256"
	"errors"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Schnorr signatures as specified by the 2019 bip-schnorr draft used by ARK Core:
// https://github.com/sipa/bips/blob/bip-schnorr/bip-schnorr.mediawiki
//
// This is not BIP-340 (which uses tagged hashes and x-only public keys), so it
// cannot be replaced with btcec/v2/schnorr. Ported from
// github.com/hbakhtiyor/schnorr (MIT License, Copyright (c) 2019 Bakhtiyor Homidov).

var errSchnorrVerificationFailed = errors.New("signature verification failed")

// schnorrSign signs a 32 byte message hash with the private key, returning a 64 byte signature.
func schnorrSign(privateKey *secp256k1.PrivateKey, hash [32]byte) ([64]byte, error) {
	var signature [64]byte

	if privateKey.Key.IsZero() {
		return signature, errors.New("the private key must be an integer in the range 1..n-1")
	}

	// k0 = int(sha256(bytes(d) || m)) mod n
	d := privateKey.Key.Bytes()
	k0Hash := sha256.Sum256(append(d[:], hash[:]...))

	// k0 cannot be zero in practice: that needs sha256(d || m) to be a multiple of n
	var k secp256k1.ModNScalar
	k.SetBytes(&k0Hash)

	var R secp256k1.JacobianPoint
	secp256k1.ScalarBaseMultNonConst(&k, &R)
	R.ToAffine()

	// k = k0 if jacobi(y(R)) = 1, otherwise n - k0
	if !isQuadraticResidue(&R.Y) {
		k.Negate()
	}

	rX := R.X.Bytes()
	e := schnorrChallenge(rX[:], privateKey.PubKey(), hash)

	// s = k + e * d mod n
	s := e.Mul(&privateKey.Key).Add(&k)
	sBytes := s.Bytes()

	copy(signature[:32], rX[:])
	copy(signature[32:], sBytes[:])

	return signature, nil
}

// schnorrVerify verifies a 64 byte signature of a 32 byte message hash against the public key.
// Returns an error if verification fails.
func schnorrVerify(publicKey *secp256k1.PublicKey, hash [32]byte, signature [64]byte) (bool, error) {
	var r secp256k1.FieldVal
	if overflow := r.SetByteSlice(signature[:32]); overflow {
		return false, errors.New("r is larger than or equal to field size")
	}

	var s secp256k1.ModNScalar
	if overflow := s.SetByteSlice(signature[32:]); overflow {
		return false, errors.New("s is larger than or equal to curve order")
	}

	e := schnorrChallenge(signature[:32], publicKey, hash)

	// R = s * G - e * P
	var P, sG, eP, R secp256k1.JacobianPoint
	publicKey.AsJacobian(&P)
	secp256k1.ScalarBaseMultNonConst(&s, &sG)
	secp256k1.ScalarMultNonConst(e.Negate(), &P, &eP)
	secp256k1.AddNonConst(&sG, &eP, &R)

	if (R.X.IsZero() && R.Y.IsZero()) || R.Z.IsZero() {
		return false, errSchnorrVerificationFailed
	}

	R.ToAffine()

	if !isQuadraticResidue(&R.Y) || !R.X.Equals(&r) {
		return false, errSchnorrVerificationFailed
	}

	return true, nil
}

// schnorrChallenge computes e = int(sha256(bytes(x(R)) || bytes(P) || m)) mod n.
func schnorrChallenge(rX []byte, publicKey *secp256k1.PublicKey, hash [32]byte) *secp256k1.ModNScalar {
	data := make([]byte, 0, len(rX)+secp256k1.PubKeyBytesLenCompressed+len(hash))
	data = append(data, rX...)
	data = append(data, publicKey.SerializeCompressed()...)
	data = append(data, hash[:]...)

	digest := sha256.Sum256(data)

	var e secp256k1.ModNScalar
	e.SetBytes(&digest)

	return &e
}

// isQuadraticResidue reports whether the normalized field value has a square
// root modulo the field prime, i.e. whether its Jacobi symbol is 1.
func isQuadraticResidue(value *secp256k1.FieldVal) bool {
	var root secp256k1.FieldVal

	return !value.IsZero() && root.SquareRootVal(value)
}
