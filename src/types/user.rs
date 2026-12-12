use std::collections::BTreeMap;

pub type UserId = String;

pub type Meta = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: UserId,
    pub created_at: i64,
    pub disabled: bool,
    pub meta: Meta,
}
