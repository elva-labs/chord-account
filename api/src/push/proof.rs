//! One invocation of the proof that the function's role can send through
//! FCM. It is a dry run unless the event asks for delivery, and its answer
//! holds no token and no id.

use serde::Deserialize;
use serde_json::{Value, json};

use super::{PushError, RegistrationToken, Sender};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    registration_token: String,
    #[serde(default = "proof_id")]
    id: String,
    #[serde(default)]
    deliver: bool,
}

fn proof_id() -> String {
    "proof".to_owned()
}

pub async fn prove(sender: &Sender, event: Value) -> Value {
    // What is wrong with the event is not said, since serde's errors quote it.
    let Ok(event) = serde_json::from_value::<Event>(event) else {
        return json!({ "outcome": "bad_event" });
    };
    let to = RegistrationToken::new(event.registration_token);
    let result = if event.deliver {
        sender.send(&to, &event.id).await
    } else {
        sender.dry_run(&to, &event.id).await
    };
    let mut answer = match result {
        Ok(()) => json!({ "outcome": "accepted" }),
        Err(error) => {
            tracing::warn!(%error, "the message was not accepted");
            refusal(error)
        }
    };
    answer["dry_run"] = json!(!event.deliver);
    answer
}

fn refusal(error: PushError) -> Value {
    match error {
        PushError::Credentials | PushError::BadKey => json!({ "outcome": "credentials" }),
        PushError::Unreachable(step) => json!({ "outcome": "unreachable", "step": step.name() }),
        PushError::Unreadable(step) => json!({ "outcome": "unreadable", "step": step.name() }),
        PushError::Unregistered => json!({ "outcome": "unregistered" }),
        PushError::InvalidArgument => json!({ "outcome": "invalid_argument" }),
        PushError::Later { step, at } => {
            json!({ "outcome": "later", "step": step.name(), "at": at })
        }
        PushError::Refused { step, status, code } => {
            json!({ "outcome": "refused", "step": step.name(), "status": status, "code": code })
        }
    }
}
