package crypto

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransactionSignSerializeDeserializeVerifyRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	passphrase := "this is a top secret passphrase"

	transaction := NewTransaction()
	transaction.Nonce = big.NewInt(7)
	transaction.To = ContractConsensus
	transaction.Value = big.NewInt(0)
	transaction.Data = AbiEncodeFunctionCall(AbiSignatureUnvote)

	require.NoError(transaction.Sign(passphrase))

	expectedAddress, err := AddressFromPassphrase(passphrase)
	require.NoError(err)
	assert.Equal(expectedAddress, transaction.From)

	verified, err := transaction.Verify()
	require.NoError(err)
	assert.True(verified)

	serializedHex := HexEncode(transaction.Serialized)

	deserialized, err := DeserializeTransaction(serializedHex)
	require.NoError(err)

	assert.Equal(0, transaction.Nonce.Cmp(deserialized.Nonce))
	assert.Equal(0, transaction.GasPrice.Cmp(deserialized.GasPrice))
	assert.Equal(0, transaction.GasLimit.Cmp(deserialized.GasLimit))
	assert.Equal(transaction.To, deserialized.To)
	assert.Equal(0, transaction.Value.Cmp(deserialized.Value))
	assert.Equal(transaction.Data, deserialized.Data)
	assert.Equal(transaction.V, deserialized.V)
	assert.Equal(transaction.R, deserialized.R)
	assert.Equal(transaction.S, deserialized.S)
	assert.Equal(transaction.Hash, deserialized.Hash)
	assert.Equal(transaction.SenderPublicKey, deserialized.SenderPublicKey)
	assert.Equal(transaction.From, deserialized.From)

	deserializedVerified, err := deserialized.Verify()
	require.NoError(err)
	assert.True(deserializedVerified)
}

func TestTransactionVerifyFailsForWrongSigner(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	transaction := NewTransaction()
	transaction.To = ContractConsensus
	transaction.Data = AbiEncodeFunctionCall(AbiSignatureResignValidator)

	require.NoError(transaction.Sign("the real signer's passphrase"))

	otherPublicKey, err := PublicKeyFromPassphrase("a completely different passphrase")
	require.NoError(err)
	transaction.SenderPublicKey = otherPublicKey.ToHex()

	verified, err := transaction.Verify()
	require.NoError(err)
	assert.False(verified)
}

func TestTransactionSerializeUnsignedMatchesSigningHash(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	transaction := NewTransaction()
	transaction.To = ContractUsernames
	transaction.Data = AbiEncodeFunctionCall(AbiSignatureResignUsername)

	withSignature, err := transaction.Serialize(false)
	require.NoError(err)

	skipSignature, err := transaction.Serialize(true)
	require.NoError(err)

	assert.Equal(withSignature, skipSignature)
}

func TestDeserializeTransactionRejectsTruncatedData(t *testing.T) {
	assert := assert.New(t)

	// A valid RLP list containing a single short string — nowhere near the 9
	// fields [nonce, gasPrice, gasLimit, to, value, data, v, r, s] a
	// transaction needs.
	shortList := "c3820102"

	_, err := DeserializeTransaction(shortList)
	assert.ErrorIs(err, ErrDeserializeTruncated)
	assert.ErrorIs(err, ErrRlpUnexpectedEndOfData)
}

func TestTransactionWithInvalidRecipientErrors(t *testing.T) {
	assert := assert.New(t)

	transaction := NewTransaction()
	transaction.To = "not-an-address"

	_, err := transaction.SigningHash()
	assert.ErrorIs(err, ErrInvalidAddress)

	_, err = transaction.GetHash()
	assert.ErrorIs(err, ErrInvalidAddress)

	_, err = transaction.Serialize(false)
	assert.ErrorIs(err, ErrInvalidAddress)

	assert.ErrorIs(transaction.Sign(testPassphrase), ErrInvalidAddress)
	assert.ErrorIs(transaction.RecoverSender(), ErrInvalidAddress)

	transaction.R = make([]byte, 32)
	transaction.S = make([]byte, 32)
	assert.ErrorIs(transaction.LegacySecondSign(testPassphrase), ErrInvalidAddress)

	transaction.SenderPublicKey = privateKeyFromPassphrase(testPassphrase).PublicKey.ToHex()
	verified, err := transaction.Verify()
	assert.ErrorIs(err, ErrInvalidAddress)
	assert.False(verified)
}

func TestTransactionSerializeNegativeValueErrors(t *testing.T) {
	transaction := NewTransaction()
	transaction.Value = big.NewInt(-1)

	_, err := transaction.Serialize(true)

	assert.ErrorIs(t, err, ErrRlpNegativeBigInt)
}

func TestTransactionSerializeTreatsNilNumbersAsZero(t *testing.T) {
	assert := assert.New(t)

	withNil, err := (&Transaction{}).Serialize(true)
	assert.NoError(err)

	zero := big.NewInt(0)
	withZero, err := (&Transaction{Nonce: zero, GasPrice: zero, GasLimit: zero, Value: zero}).Serialize(true)
	assert.NoError(err)

	assert.Equal(withZero, withNil)
}

func TestTransactionVerifyUnsignedErrors(t *testing.T) {
	verified, err := NewTransaction().Verify()

	assert.ErrorIs(t, err, ErrTransactionNotSigned)
	assert.False(t, verified)
}

func TestTransactionVerifyInvalidSenderPublicKeyErrors(t *testing.T) {
	transaction := NewTransaction()
	transaction.SenderPublicKey = "00"

	verified, err := transaction.Verify()

	assert.Error(t, err)
	assert.False(t, verified)
}

func TestTransactionRecoverSenderInvalidSignatureErrors(t *testing.T) {
	transaction := NewTransaction()
	transaction.R = []byte{0x01}
	transaction.S = []byte{0x01}

	assert.EqualError(t, transaction.RecoverSender(), "RecoverPublicKey: R and S must each be 32 bytes")
}

func TestTransactionToMap(t *testing.T) {
	transaction, err := BuildTransfer(testAddress(0x01), big.NewInt(1))
	require.NoError(t, err)
	require.NoError(t, transaction.Sign(testPassphrase))

	transactionMap := transaction.ToMap()

	assert.Equal(t, transaction.To, transactionMap["To"])
	assert.Equal(t, transaction.Hash, transactionMap["Hash"])
}

func TestTransactionToJson(t *testing.T) {
	transaction, err := BuildTransfer(testAddress(0x01), big.NewInt(1))
	require.NoError(t, err)
	require.NoError(t, transaction.Sign(testPassphrase))

	encoded, err := transaction.ToJson()
	require.NoError(t, err)

	var decoded map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(encoded), &decoded))

	assert.Equal(t, transaction.To, decoded["to"])
	assert.Equal(t, transaction.Hash, decoded["hash"])
	assert.Equal(t, float64(1), decoded["value"])
}

// serializeTestTransaction RLP-encodes a transaction envelope from raw fields,
// so DeserializeTransaction can be given input the serializer never produces.
func serializeTestTransaction(t *testing.T, to []byte, v *big.Int, r []byte) string {
	t.Helper()

	toBytes := RlpBytes(to)
	data := RlpBytes{}
	rBytes := RlpBytes(r)
	sBytes := RlpBytes(make([]byte, 32))

	encoded, err := NewRlpList(
		NewRlpBigInt(big.NewInt(1)),
		NewRlpBigInt(big.NewInt(5)),
		NewRlpBigInt(big.NewInt(21000)),
		&toBytes,
		NewRlpBigInt(big.NewInt(0)),
		&data,
		NewRlpBigInt(v),
		&rBytes,
		&sBytes,
	).EncodeRLP()
	require.NoError(t, err)

	return HexEncode(encoded)
}

func TestDeserializeTransactionRejectsInvalidFields(t *testing.T) {
	chainId := big.NewInt(int64(GetNetwork().ChainId))
	validV := new(big.Int).Add(new(big.Int).Mul(chainId, big.NewInt(2)), big.NewInt(35))
	to := make([]byte, AddressByteLength)
	r := make([]byte, 32)

	for name, test := range map[string]struct {
		serialized string
		err        string
	}{
		"to with an invalid length": {
			serializeTestTransaction(t, make([]byte, 5), validV, r), ErrDeserializeInvalidTo.Error(),
		},
		"v below the EIP-155 range": {
			serializeTestTransaction(t, to, big.NewInt(1), r), ErrDeserializeInvalidV.Error(),
		},
		"v larger than int64": {
			serializeTestTransaction(t, to, new(big.Int).Lsh(big.NewInt(1), 70), r), ErrDeserializeInvalidV.Error(),
		},
		"r longer than 32 bytes": {
			serializeTestTransaction(t, to, validV, make([]byte, 33)), "RecoverPublicKey: R and S must each be 32 bytes",
		},
	} {
		t.Run(name, func(t *testing.T) {
			transaction, err := DeserializeTransaction(test.serialized)

			assert.EqualError(t, err, test.err)
			assert.Nil(t, transaction)
		})
	}
}

func TestDeserializeTransactionRejectsMalformedArguments(t *testing.T) {
	transaction := NewTransaction()
	transaction.To = ContractConsensus
	// The vote(address) selector without its address argument.
	transaction.Data = append(AbiFunctionSelector(AbiSignatureVote), 0x01, 0x02)
	require.NoError(t, transaction.Sign(testPassphrase))

	deserialized, err := DeserializeTransaction(HexEncode(transaction.Serialized))

	assert.ErrorIs(t, err, ErrAbiUnexpectedEndOfData)
	assert.Nil(t, deserialized)
}

func TestDeserializeTransactionRejectsNonListData(t *testing.T) {
	// An RLP string ("abc") instead of a list.
	transaction, err := DeserializeTransaction("83616263")

	assert.ErrorIs(t, err, ErrRlpUnsupportedType)
	assert.NotErrorIs(t, err, ErrDeserializeTruncated)
	assert.Nil(t, transaction)
}
