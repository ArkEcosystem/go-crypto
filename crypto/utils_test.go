package crypto

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

// captureFatal runs fn with fatal and fatalf replaced so they record their
// message instead of exiting, and returns that message.
func captureFatal(t *testing.T, fn func()) string {
	t.Helper()

	originalFatal, originalFatalf := fatal, fatalf
	t.Cleanup(func() {
		fatal, fatalf = originalFatal, originalFatalf
	})

	message := ""
	fatal = func(v ...any) {
		message = fmt.Sprint(v...)
	}
	fatalf = func(format string, v ...any) {
		message = fmt.Sprintf(format, v...)
	}

	fn()

	return message
}

func TestByte2Hex(t *testing.T) {
	assert.Equal(t, "ab", Byte2Hex(0xab))
}

func TestHex2Byte(t *testing.T) {
	assert.Equal(t, "ab01", Hex2Byte([]byte{0xab, 0x01}))
}

func TestHexDecodeInvalidHexIsFatal(t *testing.T) {
	message := captureFatal(t, func() {
		HexDecode("zz")
	})

	assert.Equal(t, "encoding/hex: invalid byte: U+007A 'z'", message)
}

func TestBase58CheckDecodeFatal(t *testing.T) {
	address, err := LegacyAddressFromPassphrase(testPassphrase, 0x1e)
	assert.NoError(t, err)

	decoded := Base58CheckDecodeFatal(address)

	assert.Equal(t, byte(0x1e), decoded[0])
	assert.Len(t, decoded, 21)
}

func TestBase58CheckDecodeFatalInvalidChecksumIsFatal(t *testing.T) {
	message := captureFatal(t, func() {
		Base58CheckDecodeFatal("qgRtTb5pnoQTqTiMgZQu")
	})

	assert.Equal(t, "checksum error", message)
}
