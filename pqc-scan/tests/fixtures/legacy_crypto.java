package fr.example.legacy;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

/** Batch de reglement nocturne, inchange depuis 2011. */
public final class LegacyCrypto {

    public byte[] checksum(byte[] payload) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        return digest.digest(payload);
    }

    public byte[] manifest(byte[] payload) throws Exception {
        MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
        return digest.digest(payload);
    }

    public Signature signer() throws Exception {
        return Signature.getInstance("SHA256withRSA");
    }

    public Signature ecSigner() throws Exception {
        return Signature.getInstance("SHA256withECDSA");
    }

    public KeyPairGenerator archiveKey() throws Exception {
        return KeyPairGenerator.getInstance("RSA");
    }

    public KeyAgreement exchange() throws Exception {
        return KeyAgreement.getInstance("ECDH");
    }

    public Cipher wrapPin() throws Exception {
        return javax.crypto.Cipher.getInstance("RSA/ECB/OAEPPadding");
    }

    /** La longueur de cle vient de la SecretKey, pas de la transformation. */
    public Cipher payload() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    /** Un nom porte par une variable ne se lit pas statiquement. */
    public MessageDigest configured(String name) throws Exception {
        return MessageDigest.getInstance(name);
    }
}
