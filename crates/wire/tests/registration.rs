use i2pr_ircd_wire::{
    Action, Direction, NicknameCommitError, Registration, RegistrationError, RegistrationOutcome,
    Reply, Session, WireError, parse_line,
};

fn step(session: &mut Session, line: &[u8]) -> Action {
    let message = parse_line(line, Direction::Client).unwrap().unwrap();
    session.handle(&message)
}

fn intent(action: Action) -> Registration {
    match action {
        Action::Register(intent) => intent,
        _ => panic!("expected registration request"),
    }
}

#[test]
fn legacy_registration_requires_explicit_external_acceptance() {
    let mut session = Session::new();
    assert!(matches!(
        step(&mut session, b"NICK Alice\r\n"),
        Action::None
    ));
    let registration = intent(step(
        &mut session,
        b"USER username host.example legacy-host :A realname\r\n",
    ));
    assert_eq!(registration.nickname(), "Alice");
    assert_eq!(registration.username(), "username");
    assert_eq!(registration.realname(), b"A realname");
    assert!(!session.is_registered());
    assert!(matches!(
        step(&mut session, b"JOIN #chat\r\n"),
        Action::Reply(Reply::NotRegistered)
    ));
    assert!(matches!(
        session.resolve_registration(registration.attempt(), true),
        Ok(RegistrationOutcome::Accepted)
    ));
    assert!(session.is_registered());
    assert!(matches!(
        step(&mut session, b"JOIN #chat\r\n"),
        Action::Dispatch
    ));
    assert!(matches!(
        session.resolve_registration(registration.attempt(), true),
        Err(RegistrationError::StaleAttempt)
    ));
}

#[test]
fn cap_ls_and_req_suspend_guest_registration_until_end() {
    let mut session = Session::new();
    assert!(matches!(
        step(&mut session, b"CAP LS 302\r\n"),
        Action::Reply(Reply::CapLs)
    ));
    assert_eq!(
        Reply::CapLs
            .encode("chat.example", None)
            .unwrap()
            .as_slice(),
        b":chat.example CAP * LS :\r\n"
    );
    assert!(matches!(
        step(&mut session, b"NICK Alice\r\n"),
        Action::None
    ));
    assert!(matches!(
        step(&mut session, b"USER u 0 * :real name\r\n"),
        Action::None
    ));
    let Action::Reply(reply @ Reply::CapNak(_)) =
        step(&mut session, b"CAP REQ :sasl message-tags\r\n")
    else {
        panic!("expected CAP NAK");
    };
    assert_eq!(
        reply
            .encode("chat.example", session.nickname())
            .unwrap()
            .as_slice(),
        b":chat.example CAP Alice NAK :sasl message-tags\r\n"
    );
    let registration = intent(step(&mut session, b"CAP END\r\n"));
    assert!(matches!(
        session.resolve_registration(registration.attempt(), true),
        Ok(RegistrationOutcome::Accepted)
    ));
    assert!(matches!(
        step(&mut session, b"CAP LIST\r\n"),
        Action::Reply(Reply::CapList)
    ));
    assert!(matches!(step(&mut session, b"CAP END\r\n"), Action::None));
}

#[test]
fn blind_cap_req_without_ls_suspends_registration() {
    let mut session = Session::new();
    assert!(matches!(
        step(&mut session, b"CAP REQ message-tags\r\n"),
        Action::Reply(Reply::CapNak(_))
    ));
    assert!(matches!(
        step(&mut session, b"USER u 0 * :real\r\n"),
        Action::None
    ));
    assert!(matches!(
        step(&mut session, b"NICK Alice\r\n"),
        Action::None
    ));
    assert!(!session.is_registered());
    let registration = intent(step(&mut session, b"CAP END\r\n"));
    assert_eq!(registration.nickname(), "Alice");
}

#[test]
fn invalid_cap_end_cannot_release_pause_and_late_cap_invalidates_pending_attempt() {
    let mut session = Session::new();
    step(&mut session, b"NICK Alice\r\n");
    let first = intent(step(&mut session, b"USER u 0 * :real\r\n"));
    assert!(matches!(
        step(&mut session, b"CAP LS 302\r\n"),
        Action::Reply(Reply::CapLs)
    ));
    assert!(matches!(
        session.resolve_registration(first.attempt(), true),
        Err(RegistrationError::StaleAttempt)
    ));
    assert!(matches!(
        step(&mut session, b"CAP END extra\r\n"),
        Action::Reply(Reply::InvalidCap)
    ));
    assert!(!session.is_registered());
    let second = intent(step(&mut session, b"CAP END\r\n"));
    assert_ne!(first.attempt(), second.attempt());
    assert!(matches!(
        session.resolve_registration(second.attempt(), true),
        Ok(RegistrationOutcome::Accepted)
    ));
}

#[test]
fn changed_nickname_fences_stale_acceptance_and_rejection_allows_retry() {
    let mut session = Session::new();
    step(&mut session, b"NICK Alice\r\n");
    let first = intent(step(&mut session, b"USER u 0 * :real\r\n"));
    let second = intent(step(&mut session, b"NICK Bob\r\n"));
    assert_ne!(first.attempt(), second.attempt());
    assert!(matches!(
        session.resolve_registration(first.attempt(), true),
        Err(RegistrationError::StaleAttempt)
    ));
    let Ok(RegistrationOutcome::Rejected(reply)) =
        session.resolve_registration(second.attempt(), false)
    else {
        panic!("expected collision");
    };
    assert_eq!(
        reply.encode("chat.example", None).unwrap().as_slice(),
        b":chat.example 433 * Bob :Nickname is already in use\r\n"
    );
    assert!(!session.is_registered());
    let third = intent(step(&mut session, b"NICK Carol\r\n"));
    assert_eq!(third.username(), "u");
    assert!(matches!(
        session.resolve_registration(third.attempt(), true),
        Ok(RegistrationOutcome::Accepted)
    ));
}

#[test]
fn invalid_nick_and_username_fail_without_echoing_raw_input() {
    let mut session = Session::new();
    let Action::Reply(reply @ Reply::ErroneousNickname) = step(&mut session, b"NICK 2invalid\r\n")
    else {
        panic!("expected bad nick");
    };
    assert_eq!(
        reply.encode("logical.example", None).unwrap().as_slice(),
        b":logical.example 432 * * :Erroneous nickname\r\n"
    );
    assert!(matches!(
        step(&mut session, b"USER bad\x02 0 * :secret\r\n"),
        Action::Close
    ));
    assert!(session.nickname().is_none());
    assert!(!session.is_registered());
}

#[test]
fn ping_echoes_only_token_and_requires_logical_server_name() {
    let mut session = Session::new();
    let Action::Reply(reply @ Reply::Pong(_)) =
        step(&mut session, b"@account=forged PING :ping token\r\n")
    else {
        panic!("expected pong");
    };
    assert_eq!(
        reply.encode("logical.example", None).unwrap().as_slice(),
        b"PONG logical.example :ping token\r\n"
    );
    assert_eq!(
        reply.encode("bad name", None),
        Err(WireError::InvalidPrefix)
    );
    assert!(matches!(
        step(&mut session, b"PING :\r\n"),
        Action::Reply(Reply::NoOrigin)
    ));
    assert!(matches!(
        step(&mut session, b"PONG token\r\n"),
        Action::None
    ));
}

#[test]
fn quit_or_unsupported_credentials_close_and_fence_pending_attempts() {
    for command in [
        b"QUIT :private reason\r\n".as_slice(),
        b"PASS secret\r\n".as_slice(),
        b"AUTHENTICATE secret\r\n".as_slice(),
    ] {
        let mut session = Session::new();
        step(&mut session, b"NICK Alice\r\n");
        let registration = intent(step(&mut session, b"USER u 0 * :real\r\n"));
        assert!(matches!(step(&mut session, command), Action::Close));
        assert!(session.nickname().is_none());
        assert!(matches!(
            session.resolve_registration(registration.attempt(), true),
            Err(RegistrationError::StaleAttempt)
        ));
        assert!(matches!(step(&mut session, b"PING q\r\n"), Action::Close));
    }
}

#[test]
fn oversized_pong_is_never_truncated_or_rendered_as_multiple_frames() {
    let mut session = Session::new();
    let mut line = b"PING :".to_vec();
    line.resize(510, b'x');
    line.extend_from_slice(b"\r\n");
    let Action::Reply(reply @ Reply::Pong(_)) = step(&mut session, &line) else {
        panic!("expected pong");
    };
    assert_eq!(
        reply.encode("logical.example", None),
        Err(WireError::TooLong)
    );
    assert_eq!(
        Reply::InputTooLong
            .encode("logical.example", None)
            .unwrap()
            .as_slice(),
        b":logical.example 417 * :Input line was too long\r\n"
    );
}

#[test]
fn registered_display_nickname_changes_only_after_host_commit() {
    let mut session = Session::new();
    assert_eq!(
        session.commit_nickname("Other"),
        Err(NicknameCommitError::NotRegistered)
    );
    step(&mut session, b"NICK Original\r\n");
    let request = intent(step(&mut session, b"USER u 0 * :real\r\n"));
    assert_eq!(
        session.commit_nickname("Other"),
        Err(NicknameCommitError::NotRegistered)
    );
    assert!(matches!(
        session.resolve_registration(request.attempt(), true),
        Ok(RegistrationOutcome::Accepted)
    ));
    assert!(matches!(
        step(&mut session, b"NICK Other\r\n"),
        Action::Dispatch
    ));
    assert_eq!(session.nickname(), Some("Original"));
    assert_eq!(
        session.commit_nickname("1invalid"),
        Err(NicknameCommitError::InvalidNickname)
    );
    assert_eq!(session.nickname(), Some("Original"));
    session.commit_nickname("Other").unwrap();
    assert_eq!(session.nickname(), Some("Other"));
    assert!(matches!(step(&mut session, b"QUIT\r\n"), Action::Close));
    assert_eq!(
        session.commit_nickname("New"),
        Err(NicknameCommitError::NotRegistered)
    );
}
