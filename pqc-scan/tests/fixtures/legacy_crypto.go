// Fixture: quantum-vulnerable and broken primitives as Go writes them.
// Not compiled by the test suite; parsed by Tree-sitter as text.

package legacy

import (
	"crypto/ecdsa"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
)

func digests(payload []byte) {
	_ = sha1.New()
	_ = sha1.Sum(payload)
	_ = sha256.New()
	_ = sha256.Sum256(payload)
}

func asymmetric() {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, _ = rsa.SignPSS(rand.Reader, key, 0, nil, nil)
	_, _ = rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, nil, nil)

	signing, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _ = ecdsa.SignASN1(rand.Reader, signing, nil)

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	_ = ed25519.Verify(pub, nil, nil)

	_ = ecdh.X25519()
}

// A callee named through a value resolves to nothing: reporting a primitive
// the file does not name would be an invention.
func indirect(newHash func() interface{}) {
	_ = newHash()
}
