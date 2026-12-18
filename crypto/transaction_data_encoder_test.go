package crypto

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncodeDataMatchesFixtures(t *testing.T) {
	t.Run("vote", func(t *testing.T) {
		assert := assert.New(t)
		require := require.New(t)

		fixture := GetTransactionFixture("vote")
		validatorAddress := AddressFromBytes(HexDecode("c3bbe9b1cee1ff85ad72b87414b0e9b7f2366763"))

		data, err := EncodeVoteData(validatorAddress)
		require.NoError(err)
		assert.Equal(HexDecode(fixture.Data.Data), data)
	})

	t.Run("unvote", func(t *testing.T) {
		assert := assert.New(t)
		fixture := GetTransactionFixture("unvote")
		assert.Equal(HexDecode(fixture.Data.Data), EncodeUnvoteData())
	})

	t.Run("validator_registration", func(t *testing.T) {
		assert := assert.New(t)
		require := require.New(t)

		fixture := GetTransactionFixture("validator_registration")
		data, err := EncodeValidatorRegistrationData(validatorPassphraseFixture, validatorRegistrantFixture)
		require.NoError(err)
		assert.Equal(HexDecode(fixture.Data.Data), data)
	})

	t.Run("validator_update", func(t *testing.T) {
		assert := assert.New(t)
		require := require.New(t)

		fixture := GetTransactionFixture("validator_update")
		data, err := EncodeValidatorUpdateData(validatorPassphraseFixture, validatorRegistrantFixture)
		require.NoError(err)
		assert.Equal(HexDecode(fixture.Data.Data), data)
	})

	t.Run("validator_resignation", func(t *testing.T) {
		assert := assert.New(t)
		fixture := GetTransactionFixture("validator_resignation")
		assert.Equal(HexDecode(fixture.Data.Data), EncodeValidatorResignationData())
	})

	t.Run("username_registration", func(t *testing.T) {
		assert := assert.New(t)
		require := require.New(t)

		fixture := GetTransactionFixture("username_registration")
		data, err := EncodeUsernameRegistrationData("fixture")
		require.NoError(err)
		assert.Equal(HexDecode(fixture.Data.Data), data)
	})

	t.Run("username_resignation", func(t *testing.T) {
		assert := assert.New(t)
		fixture := GetTransactionFixture("username_resignation")
		assert.Equal(HexDecode(fixture.Data.Data), EncodeUsernameResignationData())
	})

	t.Run("multi_payment", func(t *testing.T) {
		assert := assert.New(t)
		require := require.New(t)

		fixture := GetTransactionFixture("multi_payment")
		addresses := []string{
			AddressFromBytes(HexDecode("6f0182a0cc707b055322ccf6d4cb6a5aff1aeb22")),
			AddressFromBytes(HexDecode("c3bbe9b1cee1ff85ad72b87414b0e9b7f2366763")),
		}
		amounts := []*big.Int{big.NewInt(100000), big.NewInt(200000)}

		data, err := EncodeMultiPaymentData(addresses, amounts)
		require.NoError(err)
		assert.Equal(HexDecode(fixture.Data.Data), data)
	})
}

func TestEncodeTokenTransferData(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	data, err := EncodeTokenTransferData(testAddress(0x01), big.NewInt(750))
	require.NoError(err)
	assert.True(IsTokenTransfer(data))
}

func TestEncodeApproveContractData(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	data, err := EncodeApproveContractData(big.NewInt(500))
	require.NoError(err)
	assert.True(IsApprove(data))

	decoder, err := NewAbiDecoder(data, AbiSignatureERC20Approve, 2)
	require.NoError(err)
	spender, err := decoder.Address(0)
	require.NoError(err)
	assert.Equal(ContractBatchTransfer, spender)
}

func TestEncodeBatchTransferData(t *testing.T) {
	assert := assert.New(t)
	require := require.New(t)

	data, err := EncodeBatchTransferData(testAddress(0x04), []string{testAddress(0x01), testAddress(0x02)}, []*big.Int{big.NewInt(100), big.NewInt(200)})
	require.NoError(err)
	assert.True(IsBatchTransfer(data))
}

func TestEncodeDataRejectsInvalidInput(t *testing.T) {
	valid := testAddress(0x01)
	invalid := "not-an-address"
	one := big.NewInt(1)
	negative := big.NewInt(-1)

	for name, test := range map[string]struct {
		encode func() ([]byte, error)
		err    error
	}{
		"vote with invalid validator": {
			func() ([]byte, error) { return EncodeVoteData(invalid) }, ErrAbiInvalidAddress,
		},
		"validator registration with invalid registrant": {
			func() ([]byte, error) { return EncodeValidatorRegistrationData(testPassphrase, invalid) }, ErrInvalidProofOfPossession,
		},
		"validator update with invalid registrant": {
			func() ([]byte, error) { return EncodeValidatorUpdateData(testPassphrase, invalid) }, ErrInvalidProofOfPossession,
		},
		"multi-payment with invalid address": {
			func() ([]byte, error) { return EncodeMultiPaymentData([]string{invalid}, []*big.Int{one}) }, ErrAbiInvalidAddress,
		},
		"multi-payment with negative amount": {
			func() ([]byte, error) { return EncodeMultiPaymentData([]string{valid}, []*big.Int{negative}) }, ErrAbiNegativeUint,
		},
		"token transfer with invalid recipient": {
			func() ([]byte, error) { return EncodeTokenTransferData(invalid, one) }, ErrAbiInvalidAddress,
		},
		"token transfer with negative amount": {
			func() ([]byte, error) { return EncodeTokenTransferData(valid, negative) }, ErrAbiNegativeUint,
		},
		"approve with negative amount": {
			func() ([]byte, error) { return EncodeApproveContractData(negative) }, ErrAbiNegativeUint,
		},
		"batch transfer with invalid token": {
			func() ([]byte, error) { return EncodeBatchTransferData(invalid, []string{valid}, []*big.Int{one}) }, ErrAbiInvalidAddress,
		},
		"batch transfer with invalid recipient": {
			func() ([]byte, error) { return EncodeBatchTransferData(valid, []string{invalid}, []*big.Int{one}) }, ErrAbiInvalidAddress,
		},
		"batch transfer with negative amount": {
			func() ([]byte, error) { return EncodeBatchTransferData(valid, []string{valid}, []*big.Int{negative}) }, ErrAbiNegativeUint,
		},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := test.encode()

			assert.ErrorIs(t, err, test.err)
			assert.Nil(t, data)
		})
	}
}
