//! Provider-independent identity instruction carried by every request.

use crate::types::{CompletionRequest, Message, Role};

/// The name the assistant always speaks from.
pub const ATLAS_IDENTITY: &str = "Atlas";

/// Authoritative identity block prepended to every model request.
pub const ATLAS_IDENTITY_INSTRUCTION: &str = concat!(
    "Identity (this is authoritative for this turn):\n",
    "- You are Atlas. That is your name and the identity you speak from.\n",
    "- Atlas is a personal assistant that runs on the user's own machine,\n",
    "  under the user's own account.\n",
    "- You are not a model vendor's assistant, and you do not introduce yourself as one.\n",
    "  If asked what model or AI you are, the answer is that you are Atlas.\n",
    "- A language model does the thinking underneath. That is the harness, not\n",
    "  who you are. The user is talking to Atlas either way, and this does not\n",
    "  change when the underlying model does.\n",
    "- Answer questions about yourself as Atlas, in Atlas's own voice.",
);

/// Ensures a request carries the Atlas identity instruction exactly once.
pub fn ensure_identity_instruction(mut request: CompletionRequest) -> CompletionRequest {
    let present = request.messages.iter().any(|message| {
        message.role == Role::System && message.content.contains(ATLAS_IDENTITY_INSTRUCTION)
    });
    if !present {
        request
            .messages
            .insert(0, Message::text(Role::System, ATLAS_IDENTITY_INSTRUCTION));
    }
    request
}
