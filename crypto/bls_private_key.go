package crypto

import (
	"encoding/hex"

	blst "github.com/supranational/blst/bindings/go"
	"github.com/tyler-smith/go-bip39"
)

func (k *BLSPrivateKey) ToHex() string {
	return hex.EncodeToString(k.PrivateKey.Serialize())
}

func (k *BLSPrivateKey) FromPassphrase(passphrase string) error {
	k.PrivateKey = blsSecretKeyFromPassphrase(passphrase)

	return nil
}

func BLSPrivateKeyFromPassphrase(passphrase string) (*BLSPrivateKey, error) {
	return &BLSPrivateKey{PrivateKey: blsSecretKeyFromPassphrase(passphrase)}, nil
}

// blsSecretKeyFromPassphrase derives the BLS key for passphrase, which cannot
// fail: every passphrase gives a seed long enough for key generation.
func blsSecretKeyFromPassphrase(passphrase string) *blst.SecretKey {
	seed := bip39.NewSeed(passphrase, "")

	return blst.KeyGen(seed[:]).DeriveChildEip2333(0)
}
