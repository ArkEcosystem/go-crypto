package crypto

import (
	"fmt"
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

	assert := assert.New(t)
	assert.Equal(fixture.Data.Address, privateKey.ToAddress())
}

func TestPrivateKeyToWif(t *testing.T) {
	fixture := GetIdentityFixture()

	privateKey, _ := PrivateKeyFromPassphrase(fixture.Passphrase)

	assert := assert.New(t)
	assert.Equal(fixture.Data.WIF, privateKey.ToWif())
}

func TestPrivateKeyFromWif(t *testing.T) {
	fixture := GetIdentityFixture()

	privateKey, err := PrivateKeyFromWif(fixture.Data.WIF)

	assert := assert.New(t)
	assert.NoError(err)
	assert.Equal(fixture.Data.PrivateKey, privateKey.ToHex())
}

func TestPrivateKeyFromWifInvalidWifErrors(t *testing.T) {
	assert := assert.New(t)

	_, err := PrivateKeyFromWif("not-a-wif")
	assert.ErrorIs(err, ErrInvalidWif)
}

func TestWIFFromPassphrase(t *testing.T) {
	fixture := GetIdentityFixture()

	wif, err := WIFFromPassphrase(fixture.Passphrase)

	assert := assert.New(t)
	assert.NoError(err)
	assert.Equal(fixture.Data.WIF, wif)
}

func TestPrivateKeyFromWifWrongNetworkErrors(t *testing.T) {
	privateKey := privateKeyFromPassphrase(testPassphrase)
	privateKey.PublicKey.Network = &Network{Wif: 0x80}

	_, err := PrivateKeyFromWif(privateKey.ToWif())

	assert.ErrorIs(t, err, ErrInvalidWif)
}

func TestPrivateKeyFromWifUncompressed(t *testing.T) {
	privateKey := privateKeyFromPassphrase(testPassphrase)
	privateKey.PublicKey.isCompressed = false

	decoded, err := PrivateKeyFromWif(privateKey.ToWif())

	assert := assert.New(t)
	assert.NoError(err)
	assert.Equal(privateKey.ToHex(), decoded.ToHex())
}

func TestPrivateKeyFromWifInvalidPayloadLengthErrors(t *testing.T) {
	// Base58Check encoding of a 10-byte payload with the network's WIF version.
	_, err := PrivateKeyFromWif("6CpdbHLa7DjMTYTj178A7")

	assert.ErrorIs(t, err, ErrInvalidWif)
}

func TestEcdsaSignatureBytesRoundTrip(t *testing.T) {
	assert := assert.New(t)

	sig := privateKeyFromPassphrase(testPassphrase).Sign(keccak256([]byte("message")))

	decoded, err := EcdsaSignatureFromBytes(sig.Bytes())

	assert.NoError(err)
	assert.Equal(sig, decoded)
}

func TestEcdsaSignatureFromBytesInvalidLengthErrors(t *testing.T) {
	_, err := EcdsaSignatureFromBytes(make([]byte, 64))

	assert.EqualError(t, err, "EcdsaSignatureFromBytes: expected 65 bytes, got 64")
}

func TestEcdsaSignatureFromBytesInvalidVErrors(t *testing.T) {
	assert := assert.New(t)

	for _, v := range []byte{26, 31} {
		b := make([]byte, 65)
		b[64] = v

		_, err := EcdsaSignatureFromBytes(b)

		assert.EqualError(err, fmt.Sprintf("EcdsaSignatureFromBytes: invalid v byte %d", v))
	}
}
