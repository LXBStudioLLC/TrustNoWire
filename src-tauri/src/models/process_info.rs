use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub binary_path: Option<String>,
    pub command_line: Option<String>,
    pub is_signed: bool,
    pub signer: Option<String>,
    pub is_system_process: bool,
    pub signature_checked: bool,
}
