//! The algorithm knowledge base, as compile-time data.
//!
//! Every row cites the publication it comes from. Adding or changing a row is a
//! reviewed change like any other: the reference is what a reader checks the
//! entry against, not the commit message.
//!
//! Identifiers are parameterless where the parameter does not change the
//! post-quantum verdict. Shor's algorithm breaks RSA-2048 and RSA-4096 alike,
//! so a single `RSA-KEY-TRANSPORT` entry covers both. AES is the exception:
//! 128 and 256 bits land on opposite sides of the Grover margin, so they are
//! separate rows.
//!
//! No detector reports the observed key size today. That is a known gap, not an
//! omission of this module: it becomes blocking the day a row depends on the
//! size, which the dated ANSSI rules on RSA moduli will require.

use pqc_core::algorithm::{AnssiStatus, NistStandard, Primitive, QuantumRisk};

/// One row of the knowledge base.
pub(crate) struct Entry {
    /// Normalised identifier, unique across the table.
    pub(crate) id: &'static str,
    /// Other spellings that resolve to this row, already normalised.
    pub(crate) aliases: &'static [&'static str],
    /// Function the primitive performs.
    pub(crate) primitive: Primitive,
    /// Exposure to quantum attack.
    pub(crate) risk: QuantumRisk,
    /// ANSSI position on this primitive.
    pub(crate) status: AnssiStatus,
    /// Recommended replacement, when the primitive requires one.
    ///
    /// `classical` is `Some` when the post-quantum mechanism does not satisfy
    /// the reference on its own: ANSSI-PG-083 v3.00 sections 2.2.2 et 2.2.3
    /// state that neither ML-KEM nor ML-DSA does, whatever the parameter set.
    pub(crate) replacement: Option<Target>,
    /// Publication or clause the row is drawn from.
    pub(crate) reference: &'static str,
}

/// A replacement row, before conversion to `pqc_core::algorithm::Replacement`.
pub(crate) struct Target {
    /// Post-quantum primitive to migrate to.
    pub(crate) post_quantum: &'static str,
    /// Classical primitive it must be combined with, when hybridation is
    /// required for conformance.
    pub(crate) classical: Option<&'static str>,
    /// Publication the post-quantum primitive is standardised under.
    pub(crate) standard: NistStandard,
}

/// Shorthand for a target that requires hybridation.
const fn hybrid(
    post_quantum: &'static str,
    classical: &'static str,
    standard: NistStandard,
) -> Option<Target> {
    Some(Target {
        post_quantum,
        classical: Some(classical),
        standard,
    })
}

/// Shorthand for a target that stands on its own.
const fn direct(post_quantum: &'static str, standard: NistStandard) -> Option<Target> {
    Some(Target {
        post_quantum,
        classical: None,
        standard,
    })
}

/// The knowledge base.
pub(crate) const ENTRIES: &[Entry] = &[
    // --- Primitives cassees par Shor -------------------------------------
    // Classe en `KeyExchange` et non en `Encryption` : dans les artefacts que
    // cet outil examine (suites TLS, certificats, configurations), rsaEncryption
    // designe du transport de cle. C'est exactement ce qu'un KEM remplace, et
    // c'est ce qui rend la cible ML-KEM coherente en famille. Le cas du
    // chiffrement de charge utile par RSA-OAEP migre vers la meme cible, en
    // construction KEM-DEM.
    Entry {
        id: "RSA-KEY-TRANSPORT",
        aliases: &[
            "RSA",
            "RSA-ENCRYPTION",
            "RSA-1024",
            "RSA-2048",
            "RSA-3072",
            "RSA-4096",
            "RSAENCRYPTION",
            "RSA-OAEP",
            "RSAES-OAEP",
            "RSA-PKCS1",
            "1.2.840.113549.1.1.1",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-KEM-768", "ECDH", NistStandard::Fips203),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.1.1",
    },
    Entry {
        id: "RSA-SIGNATURE",
        aliases: &[
            "RSA-PSS",
            "RSASSA-PSS",
            "SHA1WITHRSA",
            "SHA1WITHRSAENCRYPTION",
            "1.2.840.113549.1.1.5",
            "SHA256WITHRSA",
            "SHA256WITHRSAENCRYPTION",
            "SHA384WITHRSAENCRYPTION",
            "SHA512WITHRSAENCRYPTION",
            "1.2.840.113549.1.1.10",
            "1.2.840.113549.1.1.11",
        ],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-DSA-65", "ECDSA", NistStandard::Fips204),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2.1.1 et 2.2.3",
    },
    Entry {
        id: "ECDSA",
        aliases: &[
            "ES256",
            "ES384",
            "ES512",
            "ECDSA-WITH-SHA256",
            "ECDSA-WITH-SHA384",
            "1.2.840.10045.4.3.2",
            "1.2.840.10045.4.3.3",
        ],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-DSA-65", "ECDSA", NistStandard::Fips204),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2.1.2 et 2.2.3",
    },
    // EdDSA n'est pas un alias d'ECDSA, et la raison n'est pas taxonomique.
    // La cible de migration porte le nom de la moitie classique conservee : un
    // constat Ed25519 range sous ECDSA ferait dire au rapport « garder ECDSA et
    // le combiner avec ML-DSA-65 » sur un certificat qui n'en contient pas.
    // Deux schemas distincts, deux OID distincts, deux lignes.
    Entry {
        id: "ED25519",
        aliases: &["EDDSA25519", "1.3.101.112"],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-DSA-65", "ED25519", NistStandard::Fips204),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2.1.2 et 2.2.3",
    },
    Entry {
        id: "ED448",
        aliases: &["EDDSA448", "1.3.101.113"],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-DSA-65", "ED448", NistStandard::Fips204),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2.1.2 et 2.2.3",
    },
    Entry {
        id: "ECDH",
        aliases: &[
            "ECDHE",
            // `EC` seul apparait comme type de cle (node:crypto, openssl
            // genpkey). L'usage n'est pas dit au site de generation ; on le
            // range en echange de cle, l'entree ECDSA restant atteinte par les
            // alias de signature.
            "EC",
            "X25519",
            "X448",
            // OID des courbes de Montgomery, RFC 8410 section 3. Decodes
            // depuis des certificats produits par OpenSSL 3.0, pas recopies.
            "1.3.101.110",
            "1.3.101.111",
            "SECP256R1",
            "SECP384R1",
            "PRIME256V1",
            "ID-ECPUBLICKEY",
            "1.2.840.10045.2.1",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-KEM-768", "ECDH", NistStandard::Fips203),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2.1.2 et 2.2.4",
    },
    Entry {
        id: "DSA",
        aliases: &[
            "DSS",
            "DSA-1024",
            "DSA-2048",
            "1.2.840.10040.4.1",
            // dsa-with-sha1, l'OID de signature vu dans les certificats.
            "1.2.840.10040.4.3",
        ],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Broken,
        // Plus severe que RSA et ECDSA, et pour une raison anterieure au
        // quantique : FIPS 186-5 section 4 retire la generation de signature
        // DSA - « This standard no longer approves the DSA for digital
        // signature generation ». Seule la verification de signatures
        // anterieures reste permise.
        //
        // La reference est le NIST et non l'ANSSI : ANSSI-PG-083 v3.00 ne
        // traite pas la DSA classique, seulement ECDSA et ECKCDSA. Citer
        // l'ANSSI ici aurait ete une autorite empruntee.
        status: AnssiStatus::Forbidden,
        replacement: hybrid("ML-DSA-65", "ECDSA", NistStandard::Fips204),
        reference: "FIPS 186-5 (2023-02-03), section 4",
    },
    Entry {
        id: "DH",
        aliases: &[
            "DHE",
            "DIFFIE-HELLMAN",
            "DH-1024",
            "DH-2048",
            "1.2.840.113549.1.3.1",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-KEM-768", "ECDH", NistStandard::Fips203),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.1.2",
    },
    // --- Hachage ----------------------------------------------------------
    Entry {
        id: "SHA-1",
        aliases: &["SHA1", "SHA-160", "1.3.14.3.2.26"],
        // Grover ne fait que reduire la resistance a la preimage. Ce qui
        // condamne SHA-1 est classique : les collisions sont calculables depuis
        // 2017 (SHAttered). Le statut ne vient donc pas du quantique.
        primitive: Primitive::Hash,
        risk: QuantumRisk::Weakened,
        status: AnssiStatus::Forbidden,
        replacement: direct("SHA3-256", NistStandard::Fips202),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4",
    },
    Entry {
        id: "SHA-256",
        aliases: &["SHA256", "SHA2-256", "SHA-2-256", "2.16.840.1.101.3.4.2.1"],
        primitive: Primitive::Hash,
        // Grover ramene la resistance a la preimage de 2^256 a 2^128, hors de
        // portee. La resistance aux collisions n'est pas affectee dans un
        // modele realiste. NIST IR 8547 : « NIST does not expect to need to
        // transition away from these standards as part of the PQC migration ».
        // Le signaler noierait les constats qui comptent.
        //
        // La reference est un Initial Public Draft, pas un document final. Le
        // suffixe ipd est dans la citation pour que le lecteur le sache.
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "NIST IR 8547 ipd (2024-11), section 4.1.3",
    },
    // SHA-384 et SHA-512 sont ici parce qu'un scanner de certificats les
    // rencontre constamment : ce sont les condensats des suites de signature
    // RSA et ECDSA les plus courantes apres SHA-256. Meme raisonnement que
    // pour SHA-256, avec une marge plus large encore.
    Entry {
        id: "SHA-384",
        aliases: &["SHA384", "SHA2-384", "2.16.840.1.101.3.4.2.2"],
        primitive: Primitive::Hash,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "NIST IR 8547 ipd (2024-11), section 4.1.3",
    },
    Entry {
        id: "SHA-512",
        aliases: &["SHA512", "SHA2-512", "2.16.840.1.101.3.4.2.3"],
        primitive: Primitive::Hash,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "NIST IR 8547 ipd (2024-11), section 4.1.3",
    },
    // --- Symetrique -------------------------------------------------------
    Entry {
        id: "AES-128-GCM",
        aliases: &["AES-128", "AES128-GCM", "AES-128-CBC", "AES128"],
        primitive: Primitive::Symmetric,
        // 128 bits de securite classique, 64 bits face a Grover. C'est le seul
        // cas ou la taille de parametre change le verdict, d'ou deux lignes
        // distinctes pour AES.
        risk: QuantumRisk::Weakened,
        // `Compliant` et non `Deprecated`. L'ANSSI ne deprecie pas AES-128 :
        // RegleTailleCleSym fixe le minimum a 128 bits, qu'il respecte. C'est
        // RecoPQTailleCleSym qu'il ne respecte pas - « lorsqu'une securite
        // post-quantique est visee, il est recommande d'employer des cles
        // symetriques d'au moins 192 bits ».
        //
        // La migration est donc portee par `QuantumRisk::Weakened`, pas par le
        // statut. Ecrire `Deprecated` aurait prete a l'ANSSI une position
        // qu'elle ne tient pas.
        status: AnssiStatus::Compliant,
        // AES-192 satisfait deja RecoPQTailleCleSym. La table ne porte que
        // AES-256 comme cible, donc la recommandation emise ici est plus
        // stricte que la source citee : c'est un choix, pas une lecture.
        replacement: direct("AES-256-GCM", NistStandard::Fips197),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.1",
    },
    Entry {
        id: "AES-256-GCM",
        aliases: &["AES-256", "AES256-GCM", "AES-256-CBC", "AES256"],
        primitive: Primitive::Symmetric,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "FIPS 197 (2023-05)",
    },
    // --- Cibles post-quantiques -------------------------------------------
    Entry {
        id: "ML-KEM-768",
        aliases: &["KYBER-768", "CRYSTALS-KYBER-768", "MLKEM768"],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        // Recommande en hybridation, pas seul. PG-083 section 2.2.2 :
        // « utilise sans hybridation et quel que soit le jeu de parametres
        // utilise, le mecanisme d'encapsulation de cles ML-KEM ne respecte pas
        // la regle RegleSecuAsym ». C'est pour cela que les cibles de migration
        // de cette table sont des `MigrationTarget::Hybrid`.
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "FIPS 203 (2024-08-13) ; ANSSI-PG-083 v3.00, section 2.2.2",
    },
    Entry {
        id: "ML-DSA-65",
        aliases: &["DILITHIUM-3", "CRYSTALS-DILITHIUM-3", "MLDSA65"],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Resistant,
        // Meme reserve qu'au-dessus, PG-083 section 2.2.3 pour la signature.
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "FIPS 204 (2024-08-13) ; ANSSI-PG-083 v3.00, section 2.2.3",
    },
    // La seule primitive post-quantique de cette table qui soit conforme sans
    // hybridation, et la raison pour laquelle la distinction entre cible
    // directe et cible hybride n'est pas cosmetique. Sa securite repose sur une
    // fonction de hachage conforme, ce qui satisfait a la fois RegleSecuAsym et
    // ReglePQSecuAsym. PG-083 : « peut donc etre utilise tel quel apres 2030 ».
    //
    // Identifiant sans jeu de parametres : comme pour RSA, le parametre ne
    // change pas le verdict post-quantique. Les signatures SLH-DSA sont en
    // revanche bien plus volumineuses que celles de ML-DSA, ce qui en fait un
    // choix de conception et non un remplacement transparent.
    Entry {
        id: "SLH-DSA",
        aliases: &["SPHINCS+", "SPHINCSPLUS", "SLH-DSA-SHA2-192S"],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.3",
    },
    Entry {
        id: "SHA3-256",
        aliases: &["SHA-3-256", "SHA3256", "2.16.840.1.101.3.4.2.8"],
        primitive: Primitive::Hash,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "FIPS 202 (2015-08-05)",
    },
];
