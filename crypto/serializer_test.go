// This file is part of Ark Go Crypto.
//
// (c) Ark Ecosystem <info@ark.io>
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

package crypto

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func delegateResignation() *Transaction {
	return &Transaction{
		Fee:             FlexToshi(2500000000),
		Nonce:           1,
		SenderPublicKey: GetIdentityFixture().Data.PublicKey,
		Type:            TRANSACTION_TYPES.DelegateResignation,
		TypeGroup:       1,
		Version:         2,
	}
}

func TestSerializeUsesConfiguredNetworkWhenNetworkIsNotSet(t *testing.T) {
	useNetwork(t, NETWORKS_MAINNET)

	serialized := delegateResignation().serialize(true, true, true)

	assert.Equal(t, NETWORKS_MAINNET.Version, serialized[2])
}

func TestSerializeWithUnsupportedVersion(t *testing.T) {
	transaction := delegateResignation()
	transaction.Version = 1

	message := captureFatal(t, func() { transaction.serialize(true, true, true) })

	assert.Equal(t, "Serialization is only implemented for version 2 transactions", message)
}

func TestSerializeWithTooLongVendorField(t *testing.T) {
	transaction := delegateResignation()
	transaction.VendorField = strings.Repeat("a", 256)

	message := captureFatal(t, func() { transaction.serialize(true, true, true) })

	assert.Equal(t, "Cannot serialize: max supported vendorField is 255. Provided: 256", message)
}
