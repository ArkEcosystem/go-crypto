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

func TestPublicKeyFromHexInvalidPublicKeyErrors(t *testing.T) {
	_, err := PublicKeyFromHex("00")

	assert.Error(t, err)
}

func TestPublicKeyFromHexUncompressed(t *testing.T) {
	assert := assert.New(t)
	fixture := GetIdentityFixture()

	uncompressed := HexEncode(privateKeyFromPassphrase(fixture.Passphrase).PublicKey.SerializeUncompressed())

	publicKey, err := PublicKeyFromHex(uncompressed)

	assert.NoError(err)
	assert.Equal(uncompressed, publicKey.ToHex())
	assert.Equal(uncompressed, HexEncode(publicKey.SerializeUncompressed()))
	assert.Equal(fixture.Data.PublicKey, HexEncode(publicKey.SerializeCompressed()))
	assert.Equal(fixture.Data.Address, publicKey.ToAddress())
}

func TestRecoverPublicKeyInvalidLengthErrors(t *testing.T) {
	sig := &EcdsaSignature{R: make([]byte, 31), S: make([]byte, 32)}

	_, err := RecoverPublicKey(make([]byte, 32), sig, true)

	assert.EqualError(t, err, "RecoverPublicKey: R and S must each be 32 bytes")
}

func TestRecoverPublicKeyInvalidSignatureErrors(t *testing.T) {
	// R and S of zero are not a valid signature, so no key can be recovered.
	sig := &EcdsaSignature{R: make([]byte, 32), S: make([]byte, 32)}

	_, err := RecoverPublicKey(make([]byte, 32), sig, true)

	assert.ErrorContains(t, err, "RecoverPublicKey: ")
}

func TestPublicKeyVerifyInvalidSignatureErrors(t *testing.T) {
	publicKey := privateKeyFromPassphrase(testPassphrase).PublicKey

	verified, err := publicKey.Verify(make([]byte, 32), &EcdsaSignature{R: []byte{0x01}, S: []byte{0x01}})

	assert.Error(t, err)
	assert.False(t, verified)
}
