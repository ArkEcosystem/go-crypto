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

func TestPrivateKeyFromPassphrase(t *testing.T) {
	fixture := GetIdentityFixture()

	privateKey, _ := PrivateKeyFromPassphrase(fixture.Passphrase)

	assert := assert.New(t)
	assert.Equal(fixture.Data.PrivateKey, privateKey.ToHex())
}

func TestPrivateKeyToAddress(t *testing.T) {
	fixture := GetIdentityFixture()

	privateKey, _ := PrivateKeyFromPassphrase(fixture.Passphrase)
	privateKey.PublicKey.Network.Version = 0x1e

	assert := assert.New(t)
	assert.Equal(fixture.Data.Address, privateKey.ToAddress())
}

func TestPrivateKeyToWif(t *testing.T) {
	fixture := GetIdentityFixture()

	privateKey, _ := PrivateKeyFromPassphrase(fixture.Passphrase)

	assert := assert.New(t)
	assert.Equal(fixture.Data.WIF, privateKey.ToWif())
}

func TestPrivateKeyFromHex(t *testing.T) {
	fixture := GetIdentityFixture()

	privateKey, err := PrivateKeyFromHex(fixture.Data.PrivateKey)

	assert.NoError(t, err)
	assert.Equal(t, fixture.Data.PrivateKey, privateKey.ToHex())
	assert.Equal(t, fixture.Data.PublicKey, privateKey.PublicKey.ToHex())
}

func TestPrivateKeySignSchnorrWithInvalidHashLength(t *testing.T) {
	privateKey, _ := PrivateKeyFromPassphrase(GetIdentityFixture().Passphrase)

	signature, err := privateKey.SignSchnorr(make([]byte, 31))

	assert.Nil(t, signature)
	assert.EqualError(t, err, "SignSchnorr: message hash is 31 bytes, should be 32")
}

func TestPrivateKeySignSchnorrWithZeroPrivateKey(t *testing.T) {
	privateKey := PrivateKeyFromBytes(make([]byte, 32))

	signature, err := privateKey.SignSchnorr(make([]byte, 32))

	assert.Nil(t, signature)
	assert.EqualError(t, err, "the private key must be an integer in the range 1..n-1")
}

func TestPrivateKeySignWithUnknownSignatureType(t *testing.T) {
	useSignatureType(t, 99)

	privateKey, _ := PrivateKeyFromPassphrase(GetIdentityFixture().Passphrase)

	signature, err := privateKey.Sign(make([]byte, 32))

	assert.Nil(t, signature)
	assert.EqualError(t, err, "Sign: unknown signature type configured: 99")
}
