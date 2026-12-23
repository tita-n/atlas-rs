//! Assistant state machine shared by daemon, voice, and terminal UI.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssistantState {
    Idle,
    Listening,
    Thinking,
    Acting,
    AwaitingApproval,
    Speaking,
    Muted,
    Offline,
    Error,
}

impl AssistantState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Listening => "listening",
            Self::Thinking => "thinking",
            Self::Acting => "acting",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Speaking => "speaking",
            Self::Muted => "muted",
            Self::Offline => "offline",
            Self::Error => "error",
        }
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        use AssistantState::{
            Acting, AwaitingApproval, Error, Idle, Listening, Muted, Offline, Speaking, Thinking,
        };
        matches!(
            (self, next),
            (Offline, Idle)
                | (Error, Idle | Offline)
                | (Muted, Idle | Offline | Error)
                | (Idle, Listening | Thinking | Muted | Offline | Error)
                | (Listening, Idle | Thinking | Muted | Offline | Error)
                | (
                    Thinking,
                    Idle | Listening
                        | Acting
                        | Speaking
                        | AwaitingApproval
                        | Muted
                        | Offline
                        | Error
                )
                | (
                    Acting,
                    Idle | Listening
                        | Thinking
                        | Speaking
                        | AwaitingApproval
                        | Muted
                        | Offline
                        | Error
                )
                | (
                    AwaitingApproval,
                    Idle | Thinking | Acting | Muted | Offline | Error
                )
                | (
                    Speaking,
                    Idle | Listening | Thinking | Muted | Offline | Error
                )
        )
    }

    pub fn transition(self, next: Self) -> Result<Self, InvalidTransition> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(InvalidTransition {
                from: self,
                to: next,
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("illegal assistant state transition from {from:?} to {to:?}")]
pub struct InvalidTransition {
    pub from: AssistantState,
    pub to: AssistantState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssistantStateMachine {
    state: AssistantState,
}

impl AssistantStateMachine {
    pub const fn new(initial: AssistantState) -> Self {
        Self { state: initial }
    }

    pub const fn current(&self) -> AssistantState {
        self.state
    }

    pub fn transition(
        &mut self,
        next: AssistantState,
    ) -> Result<AssistantState, InvalidTransition> {
        let next = self.state.transition(next)?;
        self.state = next;
        Ok(next)
    }
}
