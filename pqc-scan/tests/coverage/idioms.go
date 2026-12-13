package main

import (
	"crypto/des"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	md5.New()
	des.NewTripleDESCipher(nil)
	rsa.GenerateKey(rand.Reader, 1024)
	rsa.GenerateKey(rand.Reader, bits)
	mlkem.GenerateKey1024()
}
