use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(crate) struct JwtHeader {
    pub alg: String,
    pub typ: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}
