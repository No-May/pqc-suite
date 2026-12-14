# Echantillon realiste : cles KMS et cles TLS declarees en Terraform.
resource "aws_kms_key" "signing" {
  description              = "Signature des artefacts"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "agreement" {
  key_spec  = "ECC_NIST_P384"
  key_usage = "KEY_AGREEMENT"
}

resource "aws_kms_key" "pq" {
  key_spec  = "ML_DSA_65"
  key_usage = "SIGN_VERIFY"
}

resource "aws_kms_key" "default_usage" {
  # key_usage absent : le defaut documente du fournisseur (ENCRYPT_DECRYPT) est
  # applique, en interpretation, avec une reserve visible dans le rapport.
  customer_master_key_spec = "RSA_4096"
}

resource "aws_kms_key" "ecc_no_usage" {
  # Une cle ECC KMS ne sert ni a chiffrer ni par defaut : usage non declare.
  key_spec = "ECC_NIST_P256"
}

resource "aws_kms_key" "variable_usage" {
  key_spec  = "RSA_2048"
  key_usage = var.usage
}

resource "aws_kms_key" "symmetric" {
  description = "SYMMETRIC_DEFAULT : aucune ligne du registre"
}

resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "tls_private_key" "edge" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_private_key" "variable" {
  algorithm = var.key_algorithm
}
