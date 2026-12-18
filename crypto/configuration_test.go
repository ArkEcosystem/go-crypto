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
