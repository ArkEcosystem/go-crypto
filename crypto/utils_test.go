// This file is part of Ark Go Crypto.
//
// (c) Ark Ecosystem <info@ark.io>
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

package crypto

import (
	"fmt"
	"testing"

	b58 "github.com/btcsuite/btcd/btcutil/base58"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fatalCall string

// captureFatal runs fn with fatalf replaced, and returns the message fatalf was called with.
func captureFatal(t *testing.T, fn func()) string {
	t.Helper()

	original := fatalf
	defer func() { fatalf = original }()

	fatalf = func(format string, args ...interface{}) {
		panic(fatalCall(fmt.Sprintf(format, args...)))
	}

	var message string

	func() {
		defer func() {
			if r := recover(); r != nil {
				call, ok := r.(fatalCall)
				if !ok {
					panic(r)
				}

				message = string(call)
			}
		}()

		fn()
	}()

	require.NotEmpty(t, message, "expected fatalf to be called")

	return message
}

// useSignatureType sets the signature type for the rest of the test.
func useSignatureType(t *testing.T, signatureType int) {
	original := CONFIG_SIGNATURE_TYPE
	t.Cleanup(func() { CONFIG_SIGNATURE_TYPE = original })

	CONFIG_SIGNATURE_TYPE = signatureType
}

// useNetwork sets the network for the rest of the test.
func useNetwork(t *testing.T, network *Network) {
	original := CONFIG_NETWORK
	t.Cleanup(func() { CONFIG_NETWORK = original })

	SetNetwork(network)
}

func TestByte2Hex(t *testing.T) {
	assert.Equal(t, "a", Byte2Hex(0x0a))
	assert.Equal(t, "ff", Byte2Hex(0xff))
}

func TestHex2Byte(t *testing.T) {
	assert.Equal(t, "ab01", Hex2Byte([]byte{0xab, 0x01}))
}

func TestHexDecode(t *testing.T) {
	assert.Equal(t, []byte{0xab, 0x01}, HexDecode("ab01"))
}

func TestHexDecodeWithInvalidHex(t *testing.T) {
	message := captureFatal(t, func() { HexDecode("abc") })

	assert.Equal(t, "encoding/hex: odd length hex string", message)
}

func TestBase58CheckDecodeFatal(t *testing.T) {
	fixture := GetIdentityFixture()

	decoded := Base58CheckDecodeFatal(fixture.Data.Address)

	assert.Len(t, decoded, 21)
	assert.Equal(t, NETWORKS_DEVNET.Version, decoded[0])
}

func TestBase58CheckDecodeFatalWithInvalidAddress(t *testing.T) {
	message := captureFatal(t, func() { Base58CheckDecodeFatal("_") })

	assert.Equal(t, b58.ErrInvalidFormat.Error(), message)
}
