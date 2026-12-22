//! The English text of messages (design §8). Fluent files in two languages
//! replace this module in P5.3 (ADR-007 D6).

use tameng_core::MessageId;

/// The text of a message, or `None` if it has none, which is a bug.
pub fn text(id: MessageId) -> Option<&'static str> {
    Some(match id.as_str() {
        "secrets-aws-access-key-title" => "AWS access key ID in a project file",
        "secrets-aws-access-key-description" => {
            "An access key ID names an AWS access key. It gives access only together with its \
             secret access key, which is often stored nearby."
        }
        "secrets-aws-access-key-fix-now" => {
            "Check whether the secret access key was exposed too. If it may have been, create a \
             new key and deactivate this one in AWS. Deleting the line is not enough: the key \
             stays valid, and Git keeps old versions."
        }
        "secrets-aws-access-key-fix-lasting" => {
            "Load credentials at run time, from the environment or a secret manager, or use an \
             IAM role without long-lived keys."
        }
        _ => return None,
    })
}
