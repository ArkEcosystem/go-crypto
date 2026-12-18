package crypto

import (
	"encoding/hex"

	blst "github.com/supranational/blst/bindings/go"
)

func (k *BLSPublicKey) ToHex() string {
	return hex.EncodeToString(k.PublicKey.Compress())
}

func (k *BLSPublicKey) FromPassphrase(passphrase string) error {
	k.PublicKey = new(blst.P1Affine).From(blsSecretKeyFromPassphrase(passphrase))

	return nil
}

func BLSPublicKeyFromPassphrase(passphrase string) (*BLSPublicKey, error) {
	return &BLSPublicKey{PublicKey: new(blst.P1Affine).From(blsSecretKeyFromPassphrase(passphrase))}, nil
}
