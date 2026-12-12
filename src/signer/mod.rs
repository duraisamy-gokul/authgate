mod ed25519;
mod types;

pub use types::{Ed25519Signer, Ed25519Verifier, KeySet, TokenSigner, TokenVerifier};

impl KeySet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, verifier: Box<dyn TokenVerifier>) -> Self {
        self.verifiers.push(verifier);
        self
    }

    pub(crate) fn select(
        &self,
        algorithm: &str,
        key_id: Option<&str>,
    ) -> Option<&dyn TokenVerifier> {
        self.verifiers
            .iter()
            .map(|v| v.as_ref())
            .find(|v| v.algorithm() == algorithm && kid_matches(v.key_id(), key_id))
    }
}

fn kid_matches(expected: Option<&str>, presented: Option<&str>) -> bool {
    match (expected, presented) {
        (None, _) => true,
        (Some(expected), Some(presented)) => expected == presented,
        (Some(_), None) => false,
    }
}
