package crypto

import (
	"encoding/hex"
	"fmt"
	"log"
	"strings"

	b58 "github.com/btcsuite/btcd/btcutil/base58"
)

func Byte2Hex(data byte) string {
	return fmt.Sprintf("%x", data)
}

func Hex2Byte(data []byte) string {
	return strings.ToLower(fmt.Sprintf("%X", data))
}

func HexEncode(data []byte) string {
	return hex.EncodeToString(data)
}

// fatal and fatalf exit the program on input that cannot be handled. Tests
// replace them to check those paths without exiting.
var (
	fatal  = log.Fatal
	fatalf = log.Fatalf
)

func HexDecode(data string) []byte {
	result, err := hex.DecodeString(data)

	if err != nil {
		fatal(err.Error())
	}

	return result
}

func Base58CheckDecodeFatal(data string) []byte {
	decoded, version, err := b58.CheckDecode(data)

	if err != nil {
		fatal(err.Error())
	}

	return append([]byte{version}, decoded...)
}
