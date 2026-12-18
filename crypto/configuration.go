// This file is part of Ark Go Crypto.
//
// (c) Ark Ecosystem <info@ark.io>
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

package crypto

var (
	CONFIG_NETWORK = &Network{}
	CONFIG_FEES    = []FlexToshi{
		TRANSACTION_FEES.Transfer,
		TRANSACTION_FEES.SecondSignatureRegistration,
		TRANSACTION_FEES.DelegateRegistration,
		TRANSACTION_FEES.Vote,
		TRANSACTION_FEES.MultiSignatureRegistration,
		TRANSACTION_FEES.Ipfs,
		TRANSACTION_FEES.MultiPayment,
		TRANSACTION_FEES.DelegateResignation,
	}
	CONFIG_SIGNATURE_TYPE = SIGNATURE_TYPE_SCHNORR
)

func GetNetwork() *Network {
	if CONFIG_NETWORK.Version == 0 {
		return NETWORKS_DEVNET
	}

	return CONFIG_NETWORK
}

func SetNetwork(network *Network) {
	CONFIG_NETWORK = network
}

// GetFee returns the configured fee for the transaction type, or 0 if none is configured
func GetFee(transactionType uint16) FlexToshi {
	if int(transactionType) >= len(CONFIG_FEES) {
		return 0
	}

	return CONFIG_FEES[transactionType]
}

func SetFee(transactionType uint16, value FlexToshi) {
	if missing := int(transactionType) - len(CONFIG_FEES) + 1; missing > 0 {
		CONFIG_FEES = append(CONFIG_FEES, make([]FlexToshi, missing)...)
	}

	CONFIG_FEES[transactionType] = value
}
