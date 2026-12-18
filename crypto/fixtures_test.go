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

func TestGetFileWithMissingFile(t *testing.T) {
	message := captureFatal(t, func() { GetFile("fixtures/missing.json") })

	assert.Contains(t, message, "Cannot read file fixtures/missing.json: ")
}
