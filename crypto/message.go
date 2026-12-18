// This file is part of Ark Go Crypto.
//
// (c) Ark Ecosystem <info@ark.io>
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/fatih/structs"
)

func SignMessage(message string, passphrase string) (*Message, error) {
	privateKey, _ := PrivateKeyFromPassphrase(passphrase)

	hash := sha256.Sum256([]byte(message))

	signature, err := privateKey.Sign(hash[:])

	if err != nil {
		return nil, err
	}

	return &Message{
		PublicKey: HexEncode(privateKey.PublicKey.Serialize()),
		Signature: HexEncode(signature),
		Message:   message,
	}, nil
}

func (message *Message) Verify() (bool, error) {
	publicKeyBytes, err := hex.DecodeString(message.PublicKey)

	if err != nil {
		return false, err
	}

	publicKey, err := PublicKeyFromBytes(publicKeyBytes)

	if err != nil {
		return false, err
	}

	signature, err := hex.DecodeString(message.Signature)

	if err != nil {
		return false, err
	}

	hash := sha256.Sum256([]byte(message.Message))

	return publicKey.Verify(signature, hash[:])
}

func (message *Message) ToMap() map[string]interface{} {
	return structs.Map(message)
}

func (message *Message) ToJson() (string, error) {
	jason, err := json.Marshal(message)

	return string(jason), err
}
