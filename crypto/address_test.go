package crypto

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAddressFromPassphrase(t *testing.T) {
	fixture := GetIdentityFixture()

	address, _ := AddressFromPassphrase(fixture.Passphrase)

	assert := assert.New(t)
	assert.Equal(fixture.Data.Address, address)
}

func TestAddressFromPublicKey(t *testing.T) {
	fixture := GetIdentityFixture()

	address, err := AddressFromPublicKey(fixture.Data.PublicKey)

	assert := assert.New(t)
	assert.NoError(err)
	assert.Equal(fixture.Data.Address, address)
}

func TestAddressFromPrivateKey(t *testing.T) {
	fixture := GetIdentityFixture()

	address, err := AddressFromPrivateKey(fixture.Data.PrivateKey)

	assert := assert.New(t)
	assert.NoError(err)
	assert.Equal(fixture.Data.Address, address)
}

func TestValidateAddress(t *testing.T) {
	fixture := GetIdentityFixture()

	assert := assert.New(t)

	assert.True(ValidateAddress(fixture.Data.Address))
	assert.False(ValidateAddress("_"))
}

func TestAddressFromPublicKeyInvalidPublicKeyErrors(t *testing.T) {
	_, err := AddressFromPublicKey("00")

	assert.Error(t, err)
}

func TestAddressToBytesInvalidHexErrors(t *testing.T) {
	_, err := AddressToBytes("0x" + strings.Repeat("zz", AddressByteLength))

	assert.ErrorIs(t, err, ErrInvalidAddress)
}

func TestIsChecksumValidAddress(t *testing.T) {
	assert := assert.New(t)

	// ContractConsensus is EIP-55 checksummed, and its first letter is an
	// upper case "B".
	checksummed := ContractConsensus
	wrongChecksum := strings.Replace(checksummed, "B", "b", 1)

	assert.True(isChecksumValidAddress(checksummed))
	assert.True(isChecksumValidAddress(strings.ToLower(checksummed)))
	assert.True(isChecksumValidAddress("0x" + strings.ToUpper(checksummed[2:])))
	assert.False(isChecksumValidAddress(wrongChecksum))
	assert.False(isChecksumValidAddress("not-an-address"))
}
