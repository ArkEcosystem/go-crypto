package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignMessageMatchesPhpTsFixture(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	fixture := GetMessageFixture()

	signed, err := SignMessage(fixture.Data.Message, fixture.Passphrase)
	require.NoError(err)

	assert.Equal(fixture.Data.PublicKey, signed.PublicKey)
	assert.Equal(fixture.Data.Signature, signed.Signature)
}

func TestMessageVerify(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	fixture := GetMessageFixture()

	message := &Message{
		PublicKey: fixture.Data.PublicKey,
		Signature: fixture.Data.Signature,
		Message:   fixture.Data.Message,
	}

	verified, err := message.Verify()
	require.NoError(err)
	assert.True(verified)
}

func TestMessageVerifyRejectsTamperedMessage(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	signed, err := SignMessage("original message", testPassphrase)
	require.NoError(err)

	signed.Message = "tampered message"

	verified, err := signed.Verify()
	require.NoError(err)
	assert.False(verified)
}

func TestMessageVerifyInvalidPublicKeyErrors(t *testing.T) {
	fixture := GetMessageFixture()

	message := &Message{PublicKey: "00", Signature: fixture.Data.Signature, Message: fixture.Data.Message}

	verified, err := message.Verify()

	assert.Error(t, err)
	assert.False(t, verified)
}

func TestMessageVerifyInvalidSignatureErrors(t *testing.T) {
	fixture := GetMessageFixture()

	message := &Message{PublicKey: fixture.Data.PublicKey, Signature: "00", Message: fixture.Data.Message}

	verified, err := message.Verify()

	assert.EqualError(t, err, "EcdsaSignatureFromBytes: expected 65 bytes, got 1")
	assert.False(t, verified)
}

func TestMessageVerifyNonHexPublicKeyErrors(t *testing.T) {
	fixture := GetMessageFixture()

	message := &Message{PublicKey: "not hex", Signature: fixture.Data.Signature, Message: fixture.Data.Message}

	verified, err := message.Verify()

	assert.Error(t, err)
	assert.False(t, verified)
}

func TestMessageVerifyNonHexSignatureErrors(t *testing.T) {
	fixture := GetMessageFixture()

	message := &Message{PublicKey: fixture.Data.PublicKey, Signature: "not hex", Message: fixture.Data.Message}

	verified, err := message.Verify()

	assert.Error(t, err)
	assert.False(t, verified)
}

func TestMessageToMap(t *testing.T) {
	message := &Message{PublicKey: "public key", Signature: "signature", Message: "message"}

	assert.Equal(t, map[string]interface{}{
		"Message":   "message",
		"PublicKey": "public key",
		"Signature": "signature",
	}, message.ToMap())
}

func TestMessageToJson(t *testing.T) {
	message := &Message{PublicKey: "public key", Signature: "signature", Message: "message"}

	json, err := message.ToJson()

	assert.NoError(t, err)
	assert.JSONEq(t, `{"message":"message","publickey":"public key","signature":"signature"}`, json)
}
