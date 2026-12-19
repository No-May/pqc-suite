# Azure Key Vault and GCP Cloud KMS literal key specifications (ADR-049).

resource "azurerm_key_vault_key" "rsa_sign" {
  name         = "signing-key"
  key_vault_id = azurerm_key_vault.example.id
  key_type     = "RSA"
  key_size     = 3072
  key_opts     = ["sign", "verify"]
}

resource "azurerm_key_vault_key" "rsa_hsm_wrap" {
  name         = "wrap-key"
  key_vault_id = azurerm_key_vault.example.id
  key_type     = "RSA-HSM"
  key_size     = 2048
  key_opts = [
    "encrypt",
    "decrypt",
    "wrapKey",
    "unwrapKey",
  ]
}

resource "azurerm_key_vault_key" "rsa_mixed" {
  name         = "mixed-key"
  key_vault_id = azurerm_key_vault.example.id
  key_type     = "RSA"
  key_size     = 4096
  key_opts     = ["sign", "encrypt"]
}

resource "azurerm_key_vault_key" "ec_p384" {
  name         = "ec-sign-key"
  key_vault_id = azurerm_key_vault.example.id
  key_type     = "EC-HSM"
  curve        = "P-384"
  key_opts     = ["sign", "verify"]
}

resource "azurerm_key_vault_key" "ec_no_curve_no_opts" {
  name         = "ec-minimal"
  key_vault_id = azurerm_key_vault.example.id
  key_type     = "EC"
}

resource "google_kms_crypto_key" "rsa_sign" {
  name     = "gcp-rsa-sign"
  key_ring = google_kms_key_ring.ring.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm = "RSA_SIGN_PSS_2048_SHA256"
  }
}

resource "google_kms_crypto_key" "rsa_decrypt" {
  name     = "gcp-rsa-decrypt"
  key_ring = google_kms_key_ring.ring.id
  purpose  = "ASYMMETRIC_DECRYPT"

  version_template {
    algorithm = "RSA_DECRYPT_OAEP_3072_SHA256"
  }
}

resource "google_kms_crypto_key" "ec_p256" {
  name     = "gcp-ec-sign"
  key_ring = google_kms_key_ring.ring.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm = "EC_SIGN_P256_SHA256"
  }
}

resource "google_kms_crypto_key" "symmetric" {
  name     = "gcp-symmetric"
  key_ring = google_kms_key_ring.ring.id
  purpose  = "ENCRYPT_DECRYPT"

  version_template {
    algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION"
  }
}

resource "google_kms_crypto_key" "no_algorithm" {
  name     = "gcp-default-omitted"
  key_ring = google_kms_key_ring.ring.id
  purpose  = "ASYMMETRIC_SIGN"
}

resource "google_kms_crypto_key" "mac_key" {
  name     = "gcp-mac"
  key_ring = google_kms_key_ring.ring.id
  purpose  = "MAC"

  version_template {
    algorithm = "HMAC_SHA256"
  }
}
