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

func multiSignatureAsset(publicKeys ...string) *MultiSignatureRegistrationAsset {
	if len(publicKeys) == 0 {
		publicKeys = []string{
			"037eaa8cb236c40a08fcb9d6220743ee6ae1b5c40e8a77a38f286516c3ff663901",
			"0301fd417566397113ba8c55de2f093a572744ed1829b37b56a129058000ef7bce",
			"0209d3c0f68994253cee24b23df3266ba1f0ca2f0666cd69a46544d63001cdf150",
		}
	}

	return &MultiSignatureRegistrationAsset{
		Min:        2,
		PublicKeys: publicKeys,
	}
}

func TestVerifyMultiSignatureWithDuplicateSignerIndex(t *testing.T) {
	useSignatureType(t, SIGNATURE_TYPE_SCHNORR)

	transaction := transferMultiSignature(t)
	transaction.Signatures = []string{transaction.Signatures[0], transaction.Signatures[0]}

	verified, err := transaction.Verify(multiSignatureAsset())

	assert.False(t, verified)
	assert.EqualError(t, err, "VerifyMultiSignature: duplicate signer index: 0")
}

func TestVerifyMultiSignatureWithTooLargeSignerIndex(t *testing.T) {
	useSignatureType(t, SIGNATURE_TYPE_SCHNORR)

	transaction := transferMultiSignature(t)
	asset := multiSignatureAsset()
	asset.PublicKeys = asset.PublicKeys[:1]

	verified, err := transaction.Verify(asset)

	assert.False(t, verified)
	assert.EqualError(t, err, "VerifyMultiSignature: signer index too large: 1, total of 1 signers have been registered")
}

func TestVerifyMultiSignatureWithInvalidPublicKey(t *testing.T) {
	useSignatureType(t, SIGNATURE_TYPE_SCHNORR)

	transaction := transferMultiSignature(t)

	verified, err := transaction.Verify(multiSignatureAsset("00", "00", "00"))

	assert.False(t, verified)
	assert.Error(t, err)
}

func TestVerifyMultiSignatureWithTooFewSignatures(t *testing.T) {
	useSignatureType(t, SIGNATURE_TYPE_SCHNORR)

	transaction := transferMultiSignature(t)
	transaction.Signatures = transaction.Signatures[:1]

	verified, err := transaction.Verify(multiSignatureAsset())

	assert.False(t, verified)
	assert.EqualError(t, err, "VerifyMultiSignature: less than the minimum 2 signatures verified successfully")
}

func TestVerifyMultiSignatureWithoutSignatures(t *testing.T) {
	useSignatureType(t, SIGNATURE_TYPE_SCHNORR)

	transaction := transferMultiSignature(t)
	transaction.Signatures = nil

	verified, err := transaction.Verify(multiSignatureAsset())

	assert.False(t, verified)
	assert.EqualError(t, err, "VerifyMultiSignature: less than the minimum 2 signatures verified successfully (checked all)")
}

func TestVerifyWithInvalidSenderPublicKey(t *testing.T) {
	transaction := &Transaction{SenderPublicKey: "00"}

	verified, err := transaction.Verify()

	assert.False(t, verified)
	assert.Error(t, err)
}

func TestParseSignaturesWithoutSignatures(t *testing.T) {
	transaction := &Transaction{
		Serialized: []byte{0x01, 0x02},
		Signature:  "00",
	}

	transaction.ParseSignatures(2)

	assert.Empty(t, transaction.Signature)
}

func TestParseSignaturesSchnorrWithSecondSignature(t *testing.T) {
	signature := make([]byte, 64)
	secondSignature := make([]byte, 64)
	secondSignature[0] = 0x01

	transaction := (&Transaction{}).ParseSignaturesSchnorr(append(signature, secondSignature...))

	assert.Equal(t, HexEncode(signature), transaction.Signature)
	assert.Equal(t, HexEncode(secondSignature), transaction.SecondSignature)
	assert.Empty(t, transaction.Signatures)
}

func TestParseSignaturesSchnorrWithInvalidLength(t *testing.T) {
	message := captureFatal(t, func() { (&Transaction{}).ParseSignaturesSchnorr(make([]byte, 63)) })

	assert.Equal(t, "Cannot parse Schnorr signatures: remaining bytes not multiple of 65: 63", message)
}

func TestParseSignaturesECDSAWithRemainingBytes(t *testing.T) {
	signatures := append(HexDecode(GetMessageFixture().Data.Signature), 0xff, 0x01)

	message := captureFatal(t, func() { (&Transaction{}).ParseSignaturesECDSA(signatures) })

	assert.Equal(t, "All signatures parsed, but 2 bytes remain in the buffer: "+HexEncode(signatures), message)
}

func TestTransactionToMap(t *testing.T) {
	transaction := &Transaction{Amount: FlexToshi(1), Nonce: 2, Type: 3, TypeGroup: 1}

	actual := transaction.ToMap()

	assert.Equal(t, FlexToshi(1), actual["Amount"])
	assert.Equal(t, uint64(2), actual["Nonce"])
	assert.Equal(t, uint16(3), actual["Type"])
	assert.Equal(t, uint32(1), actual["TypeGroup"])
}

func TestTransactionToJson(t *testing.T) {
	transaction := &Transaction{Amount: FlexToshi(1), Nonce: 2, Type: 3, TypeGroup: 1}

	actual, err := transaction.ToJson()

	assert.NoError(t, err)
	assert.Equal(t, "{\"amount\":1,\"nonce\":\"2\",\"type\":3,\"typeGroup\":1}", actual)
}
