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

func TestFlexToshiUnmarshalJSON(t *testing.T) {
	for name, input := range map[string]string{
		"number": "123",
		"string": "\"123\"",
	} {
		t.Run(name, func(t *testing.T) {
			var value FlexToshi

			assert.NoError(t, value.UnmarshalJSON([]byte(input)))
			assert.Equal(t, FlexToshi(123), value)
		})
	}
}

func TestFlexToshiUnmarshalJSONWithInvalidString(t *testing.T) {
	var value FlexToshi

	assert.Error(t, value.UnmarshalJSON([]byte("\"abc")))
	assert.Error(t, value.UnmarshalJSON([]byte("\"abc\"")))
}
