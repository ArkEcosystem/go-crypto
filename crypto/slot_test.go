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

func TestGetEpoch(t *testing.T) {
	// 2017-03-21T13:00:00Z
	assert.Equal(t, uint32(1490101200), GetEpoch())
}

func TestGetTime(t *testing.T) {
	assert.Greater(t, GetTime(), int32(0))
}
