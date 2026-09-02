// Fixture: quantum-vulnerable and broken primitives as Rust writes them.
// Not compiled by the test suite; parsed by Tree-sitter as text.

fn digests(payload: &[u8]) {
    let _ = Sha1::new();
    let _ = Sha1::digest(payload);
    let _ = Sha256::new();
    let _ = sha2::Sha256::new();
    let _ = Sha3_256::new();
}

fn asymmetric(rng: &mut Rng) {
    let _ = RsaPrivateKey::new(rng, 2048);
    let _ = Oaep::new::<Sha256>();
    let _ = Pkcs1v15Sign::new::<Sha256>();
    let _ = ed25519_dalek::SigningKey::generate(rng);
    let _ = EphemeralSecret::random(rng);
}

fn symmetric(key: &[u8]) {
    let _ = Aes256Gcm::new(key.into());
}

// A digest named through a constant rather than a literal resolves to nothing.
fn by_constant(payload: &[u8]) {
    let _ = ring::digest::digest(&ring::digest::SHA256, payload);
}
