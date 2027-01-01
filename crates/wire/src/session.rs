use crate::{Direction, Message, WireError, encode_server_line};

const MAX_NICK: usize = 30;
const MAX_USERNAME: usize = 32;
const MAX_REALNAME: usize = 128;

fn nick_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic()
        || matches!(
            byte,
            b'[' | b']' | b'\\' | b'\x60' | b'_' | b'^' | b'{' | b'|' | b'}'
        )
}

/// The exact nickname grammar used by registration.
pub fn valid_nick(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_NICK
        && nick_start(bytes[0])
        && bytes[1..]
            .iter()
            .copied()
            .all(|byte| nick_start(byte) || byte.is_ascii_digit() || byte == b'-')
}

fn valid_username(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_USERNAME
        && bytes
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_server_name(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

struct User {
    username: String,
    realname: Vec<u8>,
}

pub struct Registration {
    attempt: u64,
    nickname: String,
    username: String,
    realname: Vec<u8>,
}

impl Registration {
    pub fn attempt(&self) -> u64 {
        self.attempt
    }

    pub fn nickname(&self) -> &str {
        &self.nickname
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn realname(&self) -> &[u8] {
        &self.realname
    }
}

pub enum Reply {
    Pong(Vec<u8>),
    CapLs,
    CapList,
    CapNak(Vec<u8>),
    InvalidCap,
    NeedMore(&'static str),
    NoOrigin,
    NoNickname,
    ErroneousNickname,
    NicknameInUse(String),
    AlreadyRegistered,
    NotRegistered,
    InputTooLong,
}

impl Reply {
    pub fn encode(&self, server_name: &str, nickname: Option<&str>) -> Result<Vec<u8>, WireError> {
        let server = server_name.as_bytes();
        if !valid_server_name(server) {
            return Err(WireError::InvalidPrefix);
        }
        let nick = nickname.unwrap_or("*").as_bytes();
        if nick != b"*" && !valid_nick(nick) {
            return Err(WireError::InvalidParameter);
        }

        match self {
            Self::Pong(token) => encode_server_line(None, b"PONG", &[server, token]),
            Self::CapLs => encode_server_line(Some(server), b"CAP", &[nick, b"LS", b""]),
            Self::CapList => encode_server_line(Some(server), b"CAP", &[nick, b"LIST", b""]),
            Self::CapNak(caps) => encode_server_line(Some(server), b"CAP", &[nick, b"NAK", caps]),
            Self::InvalidCap => encode_server_line(
                Some(server),
                b"410",
                &[nick, b"CAP", b"Invalid CAP command"],
            ),
            Self::NeedMore(command) => encode_server_line(
                Some(server),
                b"461",
                &[nick, command.as_bytes(), b"Not enough parameters"],
            ),
            Self::NoOrigin => {
                encode_server_line(Some(server), b"409", &[nick, b"No origin specified"])
            }
            Self::NoNickname => {
                encode_server_line(Some(server), b"431", &[nick, b"No nickname given"])
            }
            Self::ErroneousNickname => {
                encode_server_line(Some(server), b"432", &[nick, b"*", b"Erroneous nickname"])
            }
            Self::NicknameInUse(name) => {
                if !valid_nick(name.as_bytes()) {
                    return Err(WireError::InvalidParameter);
                }
                encode_server_line(
                    Some(server),
                    b"433",
                    &[nick, name.as_bytes(), b"Nickname is already in use"],
                )
            }
            Self::AlreadyRegistered => {
                encode_server_line(Some(server), b"462", &[nick, b"Already registered"])
            }
            Self::NotRegistered => {
                encode_server_line(Some(server), b"451", &[nick, b"You have not registered"])
            }
            Self::InputTooLong => {
                encode_server_line(Some(server), b"417", &[nick, b"Input line was too long"])
            }
        }
    }
}

pub enum Action {
    None,
    Reply(Reply),
    Register(Registration),
    Dispatch,
    Close,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationError {
    StaleAttempt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NicknameCommitError {
    NotRegistered,
    InvalidNickname,
}

pub enum RegistrationOutcome {
    Accepted,
    Rejected(Reply),
}

pub struct Session {
    nickname: Option<String>,
    user: Option<User>,
    cap_wait: bool,
    pending: Option<u64>,
    next_attempt: u64,
    registered: bool,
    closed: bool,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Self {
            nickname: None,
            user: None,
            cap_wait: false,
            pending: None,
            next_attempt: 1,
            registered: false,
            closed: false,
        }
    }

    pub fn nickname(&self) -> Option<&str> {
        self.nickname.as_deref()
    }

    /// Update the displayed nickname after the host atomically changes its reservation.
    pub fn commit_nickname(&mut self, nickname: &str) -> Result<(), NicknameCommitError> {
        if !self.is_registered() {
            return Err(NicknameCommitError::NotRegistered);
        }
        if !valid_nick(nickname.as_bytes()) {
            return Err(NicknameCommitError::InvalidNickname);
        }
        self.nickname = Some(nickname.to_owned());
        Ok(())
    }

    pub fn is_registered(&self) -> bool {
        self.registered && !self.closed
    }

    pub fn handle(&mut self, message: &Message<'_>) -> Action {
        if self.closed || message.direction() != Direction::Client {
            return self.close();
        }

        let params = message.params();
        if message.is_command(b"QUIT") {
            return self.close();
        }
        if message.is_command(b"PASS") || message.is_command(b"AUTHENTICATE") {
            return self.close();
        }
        if message.is_command(b"PING") {
            return match params.first() {
                Some(token) if !token.is_empty() => Action::Reply(Reply::Pong(token.to_vec())),
                _ => Action::Reply(Reply::NoOrigin),
            };
        }
        if message.is_command(b"PONG") {
            return Action::None;
        }
        if message.is_command(b"CAP") {
            return self.handle_cap(params);
        }

        if message.is_command(b"USER") {
            if self.registered || self.user.is_some() {
                return Action::Reply(Reply::AlreadyRegistered);
            }
            if params.len() < 4 {
                return Action::Reply(Reply::NeedMore("USER"));
            }
            if !valid_username(params[0]) || params[3].len() > MAX_REALNAME {
                return self.close();
            }
            let Ok(username) = std::str::from_utf8(params[0]) else {
                return self.close();
            };
            self.user = Some(User {
                username: username.to_owned(),
                realname: params[3].to_vec(),
            });
            return self.maybe_register();
        }
        if self.registered {
            return Action::Dispatch;
        }
        if message.is_command(b"NICK") {
            let Some(nick) = params.first() else {
                return Action::Reply(Reply::NoNickname);
            };
            if nick.is_empty() {
                return Action::Reply(Reply::NoNickname);
            }
            if !valid_nick(nick) {
                return Action::Reply(Reply::ErroneousNickname);
            }
            let Ok(nick) = std::str::from_utf8(nick) else {
                return Action::Reply(Reply::ErroneousNickname);
            };
            if self.nickname.as_deref() != Some(nick) {
                self.pending = None;
                self.nickname = Some(nick.to_owned());
            }
            return self.maybe_register();
        }

        Action::Reply(Reply::NotRegistered)
    }

    fn handle_cap(&mut self, params: &[&[u8]]) -> Action {
        let Some(command) = params.first() else {
            return Action::Reply(Reply::InvalidCap);
        };
        if command.eq_ignore_ascii_case(b"LS") || command.eq_ignore_ascii_case(b"REQ") {
            if !self.registered {
                self.cap_wait = true;
                self.pending = None;
            }
            if command.eq_ignore_ascii_case(b"LS") {
                if params.len() > 2
                    || params.get(1).is_some_and(|version| {
                        version.is_empty() || !version.iter().all(u8::is_ascii_digit)
                    })
                {
                    return Action::Reply(Reply::InvalidCap);
                }
                return Action::Reply(Reply::CapLs);
            }
            let Some(request) = params.get(1) else {
                return Action::Reply(Reply::InvalidCap);
            };
            if params.len() != 2
                || request.is_empty()
                || request.iter().any(|&byte| !(b' '..=b'~').contains(&byte))
            {
                return Action::Reply(Reply::InvalidCap);
            }
            return Action::Reply(Reply::CapNak(request.to_vec()));
        }
        if command.eq_ignore_ascii_case(b"LIST") {
            return if params.len() == 1 {
                Action::Reply(Reply::CapList)
            } else {
                Action::Reply(Reply::InvalidCap)
            };
        }
        if command.eq_ignore_ascii_case(b"END") {
            if params.len() != 1 {
                return Action::Reply(Reply::InvalidCap);
            }
            if self.registered {
                return Action::None;
            }
            self.cap_wait = false;
            return self.maybe_register();
        }
        Action::Reply(Reply::InvalidCap)
    }

    fn maybe_register(&mut self) -> Action {
        if self.cap_wait || self.pending.is_some() || self.registered || self.closed {
            return Action::None;
        }
        let (Some(nickname), Some(user)) = (&self.nickname, &self.user) else {
            return Action::None;
        };
        let attempt = self.next_attempt;
        let Some(next) = attempt.checked_add(1) else {
            return self.close();
        };
        self.next_attempt = next;
        self.pending = Some(attempt);
        Action::Register(Registration {
            attempt,
            nickname: nickname.clone(),
            username: user.username.clone(),
            realname: user.realname.clone(),
        })
    }

    pub fn resolve_registration(
        &mut self,
        attempt: u64,
        accepted: bool,
    ) -> Result<RegistrationOutcome, RegistrationError> {
        if self.closed || self.registered || self.cap_wait || self.pending != Some(attempt) {
            return Err(RegistrationError::StaleAttempt);
        }
        self.pending = None;
        if accepted {
            self.registered = true;
            Ok(RegistrationOutcome::Accepted)
        } else {
            let Some(nickname) = self.nickname.take() else {
                return Err(RegistrationError::StaleAttempt);
            };
            Ok(RegistrationOutcome::Rejected(Reply::NicknameInUse(
                nickname,
            )))
        }
    }

    fn close(&mut self) -> Action {
        self.closed = true;
        self.pending = None;
        self.nickname = None;
        self.user = None;
        Action::Close
    }
}
