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

func TestGetNetworkDefaultsToDevnet(t *testing.T) {
	useNetwork(t, &Network{})

	assert.Equal(t, NETWORKS_DEVNET, GetNetwork())
}

func TestSetNetwork(t *testing.T) {
	useNetwork(t, NETWORKS_MAINNET)

	assert.Equal(t, NETWORKS_MAINNET, GetNetwork())
}

func TestSetFee(t *testing.T) {
	original := GetFee(TRANSACTION_TYPES.Transfer)
	t.Cleanup(func() { SetFee(TRANSACTION_TYPES.Transfer, original) })

	SetFee(TRANSACTION_TYPES.Transfer, FlexToshi(123))

	assert.Equal(t, FlexToshi(123), GetFee(TRANSACTION_TYPES.Transfer))
}

func TestGetFeeForUnknownType(t *testing.T) {
	assert.Equal(t, FlexToshi(0), GetFee(8))
}

func TestSetFeeForUnknownType(t *testing.T) {
	original := append([]FlexToshi{}, CONFIG_FEES...)
	t.Cleanup(func() { CONFIG_FEES = original })

	SetFee(10, FlexToshi(456))

	assert := assert.New(t)
	assert.Equal(FlexToshi(456), GetFee(10))
	assert.Equal(FlexToshi(0), GetFee(9))
	assert.Equal(TRANSACTION_FEES.Transfer, GetFee(TRANSACTION_TYPES.Transfer))
}
