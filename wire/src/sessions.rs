use serde::{Deserialize, Serialize};

/// The `git` field of a session record, inside the record's encrypted body:
/// where the session's checkout stood when its last turn ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGit {
    /// Absent on a detached head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// The commit checked out, as a full hash.
    pub commit: String,
    /// Whether the working tree had changes that were not committed.
    #[serde(default)]
    pub dirty: bool,
    /// The last commit the branch's upstream had, as a full hash. Absent
    /// when the branch has no upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// The worktree the session ran in, as a path relative to the project
    /// with forward slashes. Absent when it ran in the project's own folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree: Option<String>,
}
