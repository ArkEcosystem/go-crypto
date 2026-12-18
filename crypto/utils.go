// This file is part of Ark Go Crypto.
//
// (c) Ark Ecosystem <info@ark.io>
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

package crypto

import (
	"encoding/hex"
	"fmt"
	"log"
	"strings"

	b58 "github.com/btcsuite/btcd/btcutil/base58"
)

// fatalf logs the message and exits. Tests replace it to check failures without exiting.
var fatalf = log.Fatalf

func Byte2Hex(data byte) string {
	return fmt.Sprintf("%x", data)
}

func Hex2Byte(data []byte) string {
	return strings.ToLower(fmt.Sprintf("%X", data))
}

func HexEncode(data []byte) string {
	return hex.EncodeToString(data)
}

func HexDecode(data string) []byte {
	result, err := hex.DecodeString(data)

	if err != nil {
		fatalf("%s", err)
	}

	return result
}

func Base58CheckDecodeFatal(data string) []byte {
	decoded, version, err := b58.CheckDecode(data)

	if err != nil {
		fatalf("%s", err)
	}

	return append([]byte{version}, decoded...)
}
