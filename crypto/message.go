package crypto

import (
	"encoding/hex"
	"encoding/json"
	"strconv"

	"github.com/fatih/structs"
)

const personalMessagePrefix = "\x19Ethereum Signed Message:\n"

func personalSignHash(message string) []byte {
	prefixed := personalMessagePrefix + strconv.Itoa(len(message)) + message
	return keccak256([]byte(prefixed))
}

func SignMessage(message string, passphrase string) (*Message, error) {
	privateKey := privateKeyFromPassphrase(passphrase)

	sig := privateKey.Sign(personalSignHash(message))

	return &Message{
		PublicKey: HexEncode(privateKey.PublicKey.Serialize()),
		Signature: HexEncode(sig.Bytes()),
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

	sigBytes, err := hex.DecodeString(message.Signature)
	if err != nil {
		return false, err
	}

	sig, err := EcdsaSignatureFromBytes(sigBytes)
	if err != nil {
		return false, err
	}

	return publicKey.Verify(personalSignHash(message.Message), sig)
}

func (message *Message) ToMap() map[string]interface{} {
	return structs.Map(message)
}

func (message *Message) ToJson() (string, error) {
	jason, err := json.Marshal(message)

	return string(jason), err
}
