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

func TestSignMessage(t *testing.T) {
	useSignatureType(t, SIGNATURE_TYPE_ECDSA)

	fixture := GetMessageFixture()

	message, _ := SignMessage(fixture.Data.Message, fixture.Passphrase)

	assert := assert.New(t)
	assert.Equal(fixture.Data.PublicKey, message.PublicKey)
	assert.Equal(fixture.Data.Signature, message.Signature)
	assert.Equal(fixture.Data.Message, message.Message)
}

func TestVerifyMessage(t *testing.T) {
	useSignatureType(t, SIGNATURE_TYPE_ECDSA)

	fixture := GetMessageFixture()

	message, _ := SignMessage(fixture.Data.Message, fixture.Passphrase)

	assert := assert.New(t)
	assert.True(message.Verify())
}

func TestMessageToMap(t *testing.T) {
	useSignatureType(t, SIGNATURE_TYPE_ECDSA)

	fixture := GetMessageFixture()

	message, _ := SignMessage(fixture.Data.Message, fixture.Passphrase)

	actual := message.ToMap()
	expected := map[string]interface{}{"Message": "Hello World", "PublicKey": "034151a3ec46b5670a682b0a63394f863587d1bc97483b1b6c70eb58e7f0aed192", "Signature": "304402200fb4adddd1f1d652b544ea6ab62828a0a65b712ed447e2538db0caebfa68929e02205ecb2e1c63b29879c2ecf1255db506d671c8b3fa6017f67cfd1bf07e6edd1cc8"}

	assert := assert.New(t)
	assert.EqualValues(expected, actual)
}

func TestMessageToJson(t *testing.T) {
	useSignatureType(t, SIGNATURE_TYPE_ECDSA)

	fixture := GetMessageFixture()

	message, _ := SignMessage(fixture.Data.Message, fixture.Passphrase)

	actual, _ := message.ToJson()
	expected := "{\"message\":\"Hello World\",\"publickey\":\"034151a3ec46b5670a682b0a63394f863587d1bc97483b1b6c70eb58e7f0aed192\",\"signature\":\"304402200fb4adddd1f1d652b544ea6ab62828a0a65b712ed447e2538db0caebfa68929e02205ecb2e1c63b29879c2ecf1255db506d671c8b3fa6017f67cfd1bf07e6edd1cc8\"}"

	assert := assert.New(t)
	assert.Equal(expected, actual)
}

func TestSignMessageWithUnknownSignatureType(t *testing.T) {
	useSignatureType(t, 99)

	fixture := GetMessageFixture()

	message, err := SignMessage(fixture.Data.Message, fixture.Passphrase)

	assert.Nil(t, message)
	assert.EqualError(t, err, "Sign: unknown signature type configured: 99")
}

func TestVerifyMessageWithInvalidPublicKey(t *testing.T) {
	fixture := GetMessageFixture()

	message := &Message{
		Message:   fixture.Data.Message,
		PublicKey: "00",
		Signature: fixture.Data.Signature,
	}

	verified, err := message.Verify()

	assert.False(t, verified)
	assert.Error(t, err)
}

func TestVerifyMessageWithTamperedMessage(t *testing.T) {
	fixture := GetMessageFixture()

	message := &Message{
		Message:   "Goodbye World",
		PublicKey: fixture.Data.PublicKey,
		Signature: fixture.Data.Signature,
	}

	verified, err := message.Verify()

	assert.False(t, verified)
	assert.NoError(t, err)
}

func TestVerifyMessageWithInvalidInput(t *testing.T) {
	fixture := GetMessageFixture()

	for name, message := range map[string]*Message{
		"PublicKeyNotHex": {Message: fixture.Data.Message, PublicKey: "not hex", Signature: fixture.Data.Signature},
		"SignatureNotHex": {Message: fixture.Data.Message, PublicKey: fixture.Data.PublicKey, Signature: "not hex"},
		"SignatureNotDER": {Message: fixture.Data.Message, PublicKey: fixture.Data.PublicKey, Signature: "3000"},
	} {
		t.Run(name, func(t *testing.T) {
			verified, err := message.Verify()

			assert.False(t, verified)
			assert.Error(t, err)
		})
	}
}
