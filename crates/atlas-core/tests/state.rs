use atlas_core::state::{AssistantState, AssistantStateMachine, InvalidTransition};

#[test]
fn serializes_every_state_with_protocol_names() {
    let expected = [
        (AssistantState::Idle, "\"idle\""),
        (AssistantState::Listening, "\"listening\""),
        (AssistantState::Thinking, "\"thinking\""),
        (AssistantState::Acting, "\"acting\""),
        (AssistantState::AwaitingApproval, "\"awaiting_approval\""),
        (AssistantState::Speaking, "\"speaking\""),
        (AssistantState::Muted, "\"muted\""),
        (AssistantState::Offline, "\"offline\""),
        (AssistantState::Error, "\"error\""),
    ];
    for (state, encoded) in expected {
        assert_eq!(
            serde_json::to_string(&state).expect("serialize state"),
            encoded
        );
        let decoded: AssistantState = serde_json::from_str(encoded).expect("deserialize state");
        assert_eq!(decoded, state);
    }
}

#[test]
fn enforces_the_complete_transition_table() {
    use AssistantState::*;

    let allowed: &[(AssistantState, &[AssistantState])] = &[
        (Offline, &[Idle]),
        (Error, &[Idle, Offline]),
        (Muted, &[Idle, Offline, Error]),
        (Idle, &[Listening, Thinking, Muted, Offline, Error]),
        (Listening, &[Idle, Thinking, Muted, Offline, Error]),
        (
            Thinking,
            &[
                Idle,
                Listening,
                Acting,
                Speaking,
                AwaitingApproval,
                Muted,
                Offline,
                Error,
            ],
        ),
        (
            Acting,
            &[
                Idle,
                Listening,
                Thinking,
                Speaking,
                AwaitingApproval,
                Muted,
                Offline,
                Error,
            ],
        ),
        (
            AwaitingApproval,
            &[Idle, Thinking, Acting, Muted, Offline, Error],
        ),
        (
            Speaking,
            &[Idle, Listening, Thinking, Muted, Offline, Error],
        ),
    ];

    let all = [
        Idle,
        Listening,
        Thinking,
        Acting,
        AwaitingApproval,
        Speaking,
        Muted,
        Offline,
        Error,
    ];
    for from in all {
        let allowed_targets = allowed
            .iter()
            .find(|(state, _)| *state == from)
            .map(|(_, targets)| *targets)
            .expect("every state covered");
        for to in all {
            let expected = allowed_targets.contains(&to);
            assert_eq!(
                from.can_transition_to(to),
                expected,
                "transition {from:?} -> {to:?}"
            );
            match from.transition(to) {
                Ok(next) => {
                    assert!(expected);
                    assert_eq!(next, to);
                }
                Err(InvalidTransition {
                    from: actual_from,
                    to: actual_to,
                }) => {
                    assert!(!expected);
                    assert_eq!((actual_from, actual_to), (from, to));
                }
            }
        }
    }
}

#[test]
fn state_machine_updates_only_on_legal_transitions() {
    let mut machine = AssistantStateMachine::new(AssistantState::Offline);
    assert_eq!(machine.current(), AssistantState::Offline);

    machine
        .transition(AssistantState::Idle)
        .expect("offline to idle is startup");
    machine
        .transition(AssistantState::Listening)
        .expect("idle to listening");
    machine
        .transition(AssistantState::Thinking)
        .expect("listening to thinking");
    assert_eq!(machine.current(), AssistantState::Thinking);

    let error = machine
        .transition(AssistantState::Offline)
        .and_then(|_| machine.transition(AssistantState::Listening))
        .expect_err("offline to listening must fail");
    assert_eq!(machine.current(), AssistantState::Offline);
    assert_eq!(error.from, AssistantState::Offline);
    assert_eq!(error.to, AssistantState::Listening);
}
