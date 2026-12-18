// This file is part of Ark Go Crypto.
//
// (c) Ark Ecosystem <info@ark.io>
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPublicKeyFromPassphrase(t *testing.T) {
	fixture := GetIdentityFixture()

	publicKey, _ := PublicKeyFromPassphrase(fixture.Passphrase)

	assert := assert.New(t)
	assert.Equal(fixture.Data.PublicKey, publicKey.ToHex())
}

func TestPublicKeyFromHex(t *testing.T) {
	fixture := GetIdentityFixture()

	publicKey, _ := PublicKeyFromHex(fixture.Data.PublicKey)

	assert := assert.New(t)
	assert.Equal(fixture.Data.PublicKey, publicKey.ToHex())
}

func TestPublicKeyFromHexWithInvalidPublicKey(t *testing.T) {
	publicKey, err := PublicKeyFromHex("00")

	assert.Nil(t, publicKey)
	assert.Error(t, err)
}

func TestPublicKeyFromBytesWithUncompressedPublicKey(t *testing.T) {
	privateKey, _ := PrivateKeyFromPassphrase(GetIdentityFixture().Passphrase)
	uncompressed := privateKey.PublicKey.SerializeUncompressed()

	publicKey, err := PublicKeyFromBytes(uncompressed)

	assert.NoError(t, err)
	assert.Len(t, uncompressed, 65)
	assert.Equal(t, HexEncode(uncompressed), publicKey.ToHex())
}

func TestPublicKeyVerifyECDSA(t *testing.T) {
	privateKey, _ := PrivateKeyFromPassphrase(GetIdentityFixture().Passphrase)
	hash := make([]byte, 32)
	signature, _ := privateKey.SignECDSA(hash)

	t.Run("valid", func(t *testing.T) {
		verified, err := privateKey.PublicKey.VerifyECDSA(signature, hash)

		assert.True(t, verified)
		assert.NoError(t, err)
	})

	t.Run("different hash", func(t *testing.T) {
		otherHash := make([]byte, 32)
		otherHash[0] = 0x01

		verified, err := privateKey.PublicKey.VerifyECDSA(signature, otherHash)

		assert.False(t, verified)
		assert.NoError(t, err)
	})

	t.Run("invalid signature", func(t *testing.T) {
		verified, err := privateKey.PublicKey.VerifyECDSA([]byte{0x30, 0x00}, hash)

		assert.False(t, verified)
		assert.Error(t, err)
	})
}

func TestPublicKeyVerifySchnorrWithInvalidInput(t *testing.T) {
	privateKey, _ := PrivateKeyFromPassphrase(GetIdentityFixture().Passphrase)
	uncompressed, _ := PublicKeyFromBytes(privateKey.PublicKey.SerializeUncompressed())

	for name, test := range map[string]struct {
		publicKey *PublicKey
		signature []byte
		hash      []byte
		err       string
	}{
		"signature length": {privateKey.PublicKey, make([]byte, 63), make([]byte, 32), "VerifySchnorr: signature is 63 bytes, should be 64"},
		"hash length":      {privateKey.PublicKey, make([]byte, 64), make([]byte, 31), "VerifySchnorr: message hash is 31 bytes, should be 32"},
		"uncompressed key": {uncompressed, make([]byte, 64), make([]byte, 32), "VerifySchnorr: public key is 65 bytes, should be 33"},
	} {
		t.Run(name, func(t *testing.T) {
			verified, err := test.publicKey.VerifySchnorr(test.signature, test.hash)

			assert.False(t, verified)
			assert.EqualError(t, err, test.err)
		})
	}
}
