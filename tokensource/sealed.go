package tokensource

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
)

// SealedCredentialAD is the additional data of the AES-256-GCM seal of a
// sealed_credential (docs/design.md section 8.1).
const SealedCredentialAD = "linkchain sealed credential v1"

// ErrSealedCredential is the error of a sealed credential that does not
// open: the decapsulation key is not the key of the credential_key of
// begin-login, or the sealed data changed.
var ErrSealedCredential = errors.New("tokensource: the sealed credential does not open: a wrong key or changed data")

// OpenSealedCredential opens the sealed_credential of poll-login with dk,
// and gives the credential. dk is the decapsulation key of the one-time
// key pair whose encapsulation key went to begin-login as credential_key:
//
//	dk, _ := mlkem.GenerateKey768()
//	key := base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
//	// begin-login with CredentialKey: &key, then poll-login
//	credential, err := tokensource.OpenSealedCredential(dk, *poll.SealedCredential)
//
// sealed is base64url without padding of the ML-KEM-768 ciphertext, the
// AES-256-GCM nonce, and the sealed credential. A wrong key or changed data
// gives ErrSealedCredential. Keep dk in memory only, and drop it after the
// sign-in.
func OpenSealedCredential(dk *mlkem.DecapsulationKey768, sealed string) (string, error) {
	if dk == nil {
		return "", errors.New("tokensource: no decapsulation key for the sealed credential")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(sealed)
	if err != nil {
		return "", errors.New("tokensource: the sealed credential is not base64url without padding")
	}
	const nonceSize = 12
	if len(b) < mlkem.CiphertextSize768+nonceSize+16 {
		return "", errors.New("tokensource: the sealed credential is too short")
	}
	ciphertext, nonce, box := b[:mlkem.CiphertextSize768], b[mlkem.CiphertextSize768:mlkem.CiphertextSize768+nonceSize], b[mlkem.CiphertextSize768+nonceSize:]
	// ML-KEM rejects implicitly: a wrong key or a changed ciphertext gives
	// another shared secret, and then the seal does not open.
	secret, err := dk.Decapsulate(ciphertext)
	if err != nil {
		return "", ErrSealedCredential
	}
	block, err := aes.NewCipher(secret)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	credential, err := gcm.Open(nil, nonce, box, []byte(SealedCredentialAD))
	if err != nil {
		return "", ErrSealedCredential
	}
	return string(credential), nil
}
