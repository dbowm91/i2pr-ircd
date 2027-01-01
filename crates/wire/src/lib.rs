#![forbid(unsafe_code)]

mod line;
mod session;

pub use line::{
    Direction, FrameError, Framer, MAX_CLIENT_LINE_BYTES, MAX_LINE_BYTES, MAX_SERVER_LINE_BYTES,
    Message, Tag, WireError, encode_server_line, parse_line,
};
pub use session::{
    Action, NicknameCommitError, Registration, RegistrationError, RegistrationOutcome, Reply,
    Session, valid_nick,
};
