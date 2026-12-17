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

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test vectors from the bip-schnorr draft, as used by github.com/hbakhtiyor/schnorr.
var schnorrTestVectors = []struct {
	privateKey  string
	publicKey   string
	message     string
	signature   string
	valid       bool
	err         string
	description string
}{
	{
		"0000000000000000000000000000000000000000000000000000000000000001",
		"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"787a848e71043d280c50470e8e1532b2dd5d20ee912a45dbdd2bd1dfbf187ef67031a98831859dc34dffeedda86831842ccd0079e1f92af177f7f22cc1dced05",
		true,
		"",
		"",
	},
	{
		"b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef",
		"02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
		"243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
		"2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
		true,
		"",
		"",
	},
	{
		"c90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b14e5c7",
		"03fac2114c2fbb091527eb7c64ecb11f8021cb45e8e7809d3c0938e4b8c0e5f84b",
		"5e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
		"00da9b08172a9b6f0466a2defd817f2d7ab437e0d253cb5395a963866b3574be00880371d01766935b92d2ab4cd5c8a2a5837ec57fed7660773a05f0de142380",
		true,
		"",
		"",
	},
	{
		"6d6c66873739bc7bfb3526629670d0ea357e92cc4581490d62779ae15f6b787b",
		"026d7f1d87ab3bbc8bc01f95d9aece1e659d6e33c880f8efa65facf83e698bbbf7",
		"b2f0cd8ecb23c1710903f872c31b0fd37e15224af457722a87c5e0c7f50fffb3",
		"68ca1cc46f291a385e7c255562068357f964532300beadffb72dd93668c0c1cac8d26132eb3200b86d66de9c661a464c6b2293bb9a9f5b966e53ca736c7e504f",
		true,
		"",
		"",
	},
	{
		"",
		"03defdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34",
		"4df3c3f68fcc83b27e9d42c90431a72499f17875c81a599b566c9889b9696703",
		"00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c6302a8dc32e64e86a333f20ef56eac9ba30b7246d6d25e22adb8c6be1aeb08d49d",
		true,
		"",
		"",
	},
	{
		"",
		"031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"52818579aca59767e3291d91b76b637bef062083284992f2d95f564ca6cb4e3530b1da849c8e8304adc0cfe870660334b3cfc18e825ef1db34cfae3dfc5d8187",
		true,
		"",
		"test fails if jacobi symbol of x(R) instead of y(R) is used",
	},
	{
		"",
		"03fac2114c2fbb091527eb7c64ecb11f8021cb45e8e7809d3c0938e4b8c0e5f84b",
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"570dd4ca83d4e6317b8ee6bae83467a1bf419d0767122de409394414b05080dce9ee5f237cbd108eabae1e37759ae47f8e4203da3532eb28db860f33d62d49bd",
		true,
		"",
		"test fails if msg is reduced",
	},
	{
		"",
		"03eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34",
		"4df3c3f68fcc83b27e9d42c90431a72499f17875c81a599b566c9889b9696703",
		"00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c6302a8dc32e64e86a333f20ef56eac9ba30b7246d6d25e22adb8c6be1aeb08d49d",
		false,
		"signature verification failed",
		"public key not on the curve",
	},
	{
		"",
		"02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
		"243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
		"2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1dfa16aee06609280a19b67a24e1977e4697712b5fd2943914ecd5f730901b4ab7",
		false,
		"signature verification failed",
		"incorrect R residuosity",
	},
	{
		"",
		"03fac2114c2fbb091527eb7c64ecb11f8021cb45e8e7809d3c0938e4b8c0e5f84b",
		"5e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
		"00da9b08172a9b6f0466a2defd817f2d7ab437e0d253cb5395a963866b3574bed092f9d860f1776a1f7412ad8a1eb50daccc222bc8c0e26b2056df2f273efdec",
		false,
		"signature verification failed",
		"negated message hash",
	},
	{
		"",
		"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"787a848e71043d280c50470e8e1532b2dd5d20ee912a45dbdd2bd1dfbf187ef68fce5677ce7a623cb20011225797ce7a8de1dc6ccd4f754a47da6c600e59543c",
		false,
		"signature verification failed",
		"negated s value",
	},
	{
		"",
		"03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
		"243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
		"2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
		false,
		"signature verification failed",
		"negated public key",
	},
	{
		"",
		"02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
		"243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
		"00000000000000000000000000000000000000000000000000000000000000009e9d01af988b5cedce47221bfa9b222721f3fa408915444a4b489021db55775f",
		false,
		"signature verification failed",
		"sG - eP is infinite. Test fails in single verification if jacobi(y(inf)) is defined as 1 and x(inf) as 0",
	},
	{
		"",
		"02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
		"243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
		"0000000000000000000000000000000000000000000000000000000000000001d37ddf0254351836d84b1bd6a795fd5d523048f298c4214d187fe4892947f728",
		false,
		"signature verification failed",
		"sG - eP is infinite. Test fails in single verification if jacobi(y(inf)) is defined as 1 and x(inf) as 1",
	},
	{
		"",
		"02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
		"243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
		"4a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
		false,
		"signature verification failed",
		"sig[0:32] is not an X coordinate on the curve",
	},
	{
		"",
		"02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
		"243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
		"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc2f1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
		false,
		"r is larger than or equal to field size",
		"sig[0:32] is equal to field size",
	},
	{
		"",
		"02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
		"243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
		"2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1dfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
		false,
		"s is larger than or equal to curve order",
		"sig[32:64] is equal to curve order",
	},
	{
		"",
		"6d6c66873739bc7bfb3526629670d0ea",
		"b2f0cd8ecb23c1710903f872c31b0fd37e15224af457722a87c5e0c7f50fffb3",
		"2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
		false,
		"signature verification failed",
		"public key is only 16 bytes",
	},
}

func toArray32(t *testing.T, hex string) [32]byte {
	var arr [32]byte
	require.Len(t, HexDecode(hex), 32)
	copy(arr[:], HexDecode(hex))

	return arr
}

func toArray64(t *testing.T, hex string) [64]byte {
	var arr [64]byte
	require.Len(t, HexDecode(hex), 64)
	copy(arr[:], HexDecode(hex))

	return arr
}

func TestSchnorrSign(t *testing.T) {
	for _, vector := range schnorrTestVectors {
		if vector.privateKey == "" {
			continue
		}

		privateKey := secp256k1.PrivKeyFromBytes(HexDecode(vector.privateKey))

		signature, err := schnorrSign(privateKey, toArray32(t, vector.message))

		require.NoError(t, err)
		assert.Equal(t, vector.signature, HexEncode(signature[:]))
		assert.Equal(t, vector.publicKey, HexEncode(privateKey.PubKey().SerializeCompressed()))
	}
}

func TestSchnorrSignWithZeroPrivateKey(t *testing.T) {
	_, err := schnorrSign(secp256k1.PrivKeyFromBytes(make([]byte, 32)), [32]byte{})

	assert.EqualError(t, err, "the private key must be an integer in the range 1..n-1")
}

func TestSchnorrVerify(t *testing.T) {
	for _, vector := range schnorrTestVectors {
		t.Run(vector.description, func(t *testing.T) {
			publicKey, err := secp256k1.ParsePubKey(HexDecode(vector.publicKey))

			if err != nil {
				// Public keys that are not valid points are rejected when parsed.
				assert.False(t, vector.valid)
				assert.True(t, strings.Contains(vector.description, "public key"))

				return
			}

			valid, err := schnorrVerify(publicKey, toArray32(t, vector.message), toArray64(t, vector.signature))

			assert.Equal(t, vector.valid, valid)

			if vector.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, vector.err)
			}
		})
	}
}
