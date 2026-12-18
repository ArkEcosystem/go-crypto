package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGetFileMissingFileIsFatal(t *testing.T) {
	message := captureFatal(t, func() {
		GetFile("./fixtures/missing.json")
	})

	assert.Contains(t, message, "Cannot read file ./fixtures/missing.json: ")
}
