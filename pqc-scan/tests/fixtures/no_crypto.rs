// Fixture: a Rust file whose call sites look like the table's without being it.

struct Sha1Like;

impl Sha1Like {
    fn new() -> Self {
        Self
    }
}

fn lookalikes() {
    let _ = Sha1Like::new();
}
