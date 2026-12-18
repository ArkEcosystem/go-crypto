package crypto

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPassphrase = "this is a top secret passphrase"

func signSerializeDeserialize(t *testing.T, transaction *Transaction) *Transaction {
	t.Helper()
	require := require.New(t)

	require.NoError(transaction.Sign(testPassphrase))

	verified, err := transaction.Verify()
	require.NoError(err)
	require.True(verified)

	deserialized, err := DeserializeTransaction(HexEncode(transaction.Serialized))
	require.NoError(err)

	deserializedVerified, err := deserialized.Verify()
	require.NoError(err)
	require.True(deserializedVerified)

	return deserialized
}

func TestBuildTransferRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	recipient := testAddress(0x01)
	transaction, err := BuildTransfer(recipient, big.NewInt(1_000_000))
	require.NoError(err)

	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsTransfer(deserialized.Data))
	assert.Equal(recipient, deserialized.To)
	assert.Equal(0, big.NewInt(1_000_000).Cmp(deserialized.Value))
}

func TestBuildTransferInvalidRecipientErrors(t *testing.T) {
	assert := assert.New(t)

	_, err := BuildTransfer("not-an-address", big.NewInt(1))
	assert.ErrorIs(err, ErrInvalidAddress)
}

func TestBuildVoteRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	validator := testAddress(0x02)
	transaction, err := BuildVote(validator)
	require.NoError(err)

	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsVote(deserialized.Data))
	assert.Equal(ContractConsensus, deserialized.To)
	assert.Equal(validator, deserialized.Vote)
}

func TestBuildUnvoteRoundTrip(t *testing.T) {
	assert := assert.New(t)

	transaction := BuildUnvote()
	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsUnvote(deserialized.Data))
	assert.Equal(ContractConsensus, deserialized.To)
}

const (
	validatorPassphraseFixture                  = "gold favorite math anchor detect march purpose such sausage crucial reform novel connect misery update episode invite salute barely garbage exclude winner visa cruise"
	validatorRegistrantFixture                  = "0x1E6747BEAa5B4076a6A98D735DF8c35a70D18Bdd"
	validatorPassphraseFixturePublicKey         = "a18dba7811b212bbb2f080d7c69935998ffbe7b38586e2d3e9e12079ea789996d1c69feb158c002aed327f69865be496"
	validatorPassphraseFixtureProofOfPossession = "8dff1b303bfacacb2eb716892b79123b256314d8fc91635aae307f0fd7faf58019bba25c494b38eb1adccd91f49923ef00e39947932d7edffe710c48b9ab61ad4a9bd48f41f9babcfdd5c88bf3ad74c4d70d091a407310297b1dc4bc84ec6d5f"
)

func TestBuildValidatorRegistrationRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	transaction, err := BuildValidatorRegistration(validatorPassphraseFixture, validatorRegistrantFixture, big.NewInt(2_500_000_000))
	require.NoError(err)

	assert.Equal(validatorPassphraseFixturePublicKey, transaction.ValidatorPublicKey)
	assert.Equal(validatorPassphraseFixtureProofOfPossession, transaction.ValidatorProof)

	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsValidatorRegistration(deserialized.Data))
	assert.Equal(ContractConsensus, deserialized.To)
	assert.Equal(validatorPassphraseFixturePublicKey, deserialized.ValidatorPublicKey)
	assert.Equal(validatorPassphraseFixtureProofOfPossession, deserialized.ValidatorProof)
	assert.Equal(0, big.NewInt(2_500_000_000).Cmp(deserialized.Value))
}

func TestBuildValidatorUpdateRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	transaction, err := BuildValidatorUpdate(validatorPassphraseFixture, validatorRegistrantFixture)
	require.NoError(err)

	assert.Equal(validatorPassphraseFixturePublicKey, transaction.ValidatorPublicKey)
	assert.Equal(validatorPassphraseFixtureProofOfPossession, transaction.ValidatorProof)

	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsUpdateValidator(deserialized.Data))
	assert.Equal(validatorPassphraseFixturePublicKey, deserialized.ValidatorPublicKey)
	assert.Equal(validatorPassphraseFixtureProofOfPossession, deserialized.ValidatorProof)
}

func TestBuildValidatorResignationRoundTrip(t *testing.T) {
	assert := assert.New(t)

	transaction := BuildValidatorResignation()
	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsValidatorResignation(deserialized.Data))
	assert.Equal(ContractConsensus, deserialized.To)
}

func TestBuildUsernameRegistrationRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	transaction, err := BuildUsernameRegistration("simple_tx_tester")
	require.NoError(err)

	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsUsernameRegistration(deserialized.Data))
	assert.Equal(ContractUsernames, deserialized.To)
	assert.Equal("simple_tx_tester", deserialized.Username)
}

func TestBuildUsernameRegistrationValidation(t *testing.T) {
	assert := assert.New(t)

	cases := []string{
		"",                              // too short
		"this_username_is_way_too_long", // too long
		"Invalid",                       // uppercase
		"_leading",                      // leading underscore
		"trailing_",                     // trailing underscore
		"double__underscore",            // consecutive underscores
	}

	for _, username := range cases {
		_, err := BuildUsernameRegistration(username)
		assert.ErrorIs(err, ErrInvalidUsername, "username %q should be rejected", username)
	}
}

func TestBuildUsernameResignationRoundTrip(t *testing.T) {
	assert := assert.New(t)

	transaction := BuildUsernameResignation()
	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsUsernameResignation(deserialized.Data))
	assert.Equal(ContractUsernames, deserialized.To)
}

func TestBuildMultiPaymentRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	addresses := []string{testAddress(0x01), testAddress(0x02)}
	amounts := []*big.Int{big.NewInt(111222), big.NewInt(222333)}

	transaction, err := BuildMultiPayment(addresses, amounts)
	require.NoError(err)

	assert.Equal(0, big.NewInt(333555).Cmp(transaction.Value)) // sum of amounts

	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsMultiPayment(deserialized.Data))
	assert.Equal(ContractMultipayment, deserialized.To)
	assert.Equal(addresses, deserialized.PaymentAddresses)
	require.Equal(len(amounts), len(deserialized.PaymentAmounts))
	for i, amount := range amounts {
		assert.Equal(0, amount.Cmp(deserialized.PaymentAmounts[i]))
	}
}

func TestBuildMultiPaymentMismatchedLengthsErrors(t *testing.T) {
	assert := assert.New(t)

	_, err := BuildMultiPayment([]string{testAddress(0x01)}, []*big.Int{})
	assert.Error(err)
}

func TestBuildMultiPaymentEmptyErrors(t *testing.T) {
	assert := assert.New(t)

	_, err := BuildMultiPayment(nil, nil)
	assert.Error(err)
}

func TestBuildEvmCallRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	to := testAddress(0x03)
	data := []byte{0xde, 0xad, 0xbe, 0xef}

	transaction, err := BuildEvmCall(to, data)
	require.NoError(err)

	deserialized := signSerializeDeserialize(t, transaction)

	// Arbitrary/unrecognized calldata: none of the known predicates match.
	assert.False(IsVote(deserialized.Data))
	assert.False(IsUnvote(deserialized.Data))
	assert.False(IsValidatorRegistration(deserialized.Data))
	assert.False(IsUsernameRegistration(deserialized.Data))
	assert.False(IsMultiPayment(deserialized.Data))
	assert.Equal(to, deserialized.To)
	assert.Equal(data, deserialized.Data)
}

func TestBuildBatchTransferRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	token := testAddress(0x04)
	recipients := []string{testAddress(0x01), testAddress(0x02)}
	amounts := []*big.Int{big.NewInt(100), big.NewInt(200)}

	transaction, err := BuildBatchTransfer(token, recipients, amounts)
	require.NoError(err)

	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsBatchTransfer(deserialized.Data))
	assert.Equal(ContractBatchTransfer, deserialized.To)
}

func TestBuildTokenApproveRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	token := testAddress(0x05)
	spender := testAddress(0x06)

	transaction, err := BuildTokenApprove(token, spender, big.NewInt(500))
	require.NoError(err)

	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsApprove(deserialized.Data))
	assert.False(IsRevoke(deserialized.Data))
	assert.Equal(token, deserialized.To)
}

func TestBuildTokenApproveZeroAmountIsRevoke(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	transaction, err := BuildTokenApprove(testAddress(0x05), testAddress(0x06), big.NewInt(0))
	require.NoError(err)

	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsRevoke(deserialized.Data))
	assert.False(IsApprove(deserialized.Data))
}

func TestBuildTokenTransferRoundTrip(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	token := testAddress(0x07)
	recipient := testAddress(0x08)

	transaction, err := BuildTokenTransfer(token, recipient, big.NewInt(750))
	require.NoError(err)

	deserialized := signSerializeDeserialize(t, transaction)

	assert.True(IsTokenTransfer(deserialized.Data))
	assert.Equal(token, deserialized.To)
}

func TestBuildersRejectInvalidInput(t *testing.T) {
	valid := testAddress(0x01)
	invalid := "not-an-address"
	one := big.NewInt(1)

	for name, test := range map[string]struct {
		build func() (*Transaction, error)
		err   error
	}{
		"vote with invalid validator": {
			func() (*Transaction, error) { return BuildVote(invalid) }, ErrAbiInvalidAddress,
		},
		"validator registration with invalid registrant": {
			func() (*Transaction, error) { return BuildValidatorRegistration(testPassphrase, invalid, one) }, ErrInvalidProofOfPossession,
		},
		"validator update with invalid registrant": {
			func() (*Transaction, error) { return BuildValidatorUpdate(testPassphrase, invalid) }, ErrInvalidProofOfPossession,
		},
		"multi-payment with invalid address": {
			func() (*Transaction, error) { return BuildMultiPayment([]string{invalid}, []*big.Int{one}) }, ErrAbiInvalidAddress,
		},
		"evm call with invalid recipient": {
			func() (*Transaction, error) { return BuildEvmCall(invalid, nil) }, ErrInvalidAddress,
		},
		"batch transfer with invalid token": {
			func() (*Transaction, error) { return BuildBatchTransfer(invalid, []string{valid}, []*big.Int{one}) }, ErrAbiInvalidAddress,
		},
		"token approve with invalid token": {
			func() (*Transaction, error) { return BuildTokenApprove(invalid, valid, one) }, ErrInvalidAddress,
		},
		"token approve with invalid spender": {
			func() (*Transaction, error) { return BuildTokenApprove(valid, invalid, one) }, ErrAbiInvalidAddress,
		},
		"token approve with negative amount": {
			func() (*Transaction, error) { return BuildTokenApprove(valid, valid, big.NewInt(-1)) }, ErrAbiNegativeUint,
		},
		"token transfer with invalid token": {
			func() (*Transaction, error) { return BuildTokenTransfer(invalid, valid, one) }, ErrInvalidAddress,
		},
		"token transfer with invalid recipient": {
			func() (*Transaction, error) { return BuildTokenTransfer(valid, invalid, one) }, ErrAbiInvalidAddress,
		},
	} {
		t.Run(name, func(t *testing.T) {
			transaction, err := test.build()

			assert.ErrorIs(t, err, test.err)
			assert.Nil(t, transaction)
		})
	}
}

func TestBuildBatchTransferMismatchedLengthsErrors(t *testing.T) {
	_, err := BuildBatchTransfer(testAddress(0x01), []string{testAddress(0x02)}, []*big.Int{})

	assert.EqualError(t, err, "crypto: batch transfer recipients and amounts must be the same length, got 1 and 0")
}

func TestBuildBatchTransferEmptyErrors(t *testing.T) {
	_, err := BuildBatchTransfer(testAddress(0x01), []string{}, []*big.Int{})

	assert.EqualError(t, err, "crypto: batch transfer requires at least one recipient")
}
