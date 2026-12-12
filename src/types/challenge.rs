use super::user::UserId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChallengePurpose {
    VerifyIdentifier,
    ResetSecret,
}

#[derive(Clone, PartialEq, Eq)]
pub struct IssuedChallenge {
    pub user_id: UserId,
    pub identifier: String,
    pub code: String,
    pub expires_at: i64,
}
