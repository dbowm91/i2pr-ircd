use std::collections::BTreeMap;

pub const MAX_LINE_BYTES: usize = 512;
const MAX_CLIENT_TAG_DATA: usize = 4094;
const MAX_SERVER_TAG_DATA: usize = 8189;
pub const MAX_CLIENT_LINE_BYTES: usize = MAX_LINE_BYTES + MAX_CLIENT_TAG_DATA + 2;
pub const MAX_SERVER_LINE_BYTES: usize = MAX_LINE_BYTES + MAX_SERVER_TAG_DATA + 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Client,
    Server,
}

impl Direction {
    fn max_tag_data(self) -> usize {
        match self {
            Self::Client => MAX_CLIENT_TAG_DATA,
            Self::Server => MAX_SERVER_TAG_DATA,
        }
    }

    fn max_line(self) -> usize {
        match self {
            Self::Client => MAX_CLIENT_LINE_BYTES,
            Self::Server => MAX_SERVER_LINE_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    TooLong,
    InvalidDelimiter,
    ContainsNul,
    Closed,
}

pub struct Framer {
    direction: Direction,
    buffer: Vec<u8>,
    closed: bool,
}

impl Framer {
    pub fn new(direction: Direction) -> Self {
        Self {
            direction,
            buffer: Vec::with_capacity(direction.max_line()),
            closed: false,
        }
    }

    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    pub fn push(&mut self, byte: u8) -> Result<Option<Vec<u8>>, FrameError> {
        if self.closed {
            return Err(FrameError::Closed);
        }
        if byte == 0 {
            return self.fail(FrameError::ContainsNul);
        }
        let after_cr = self.buffer.last() == Some(&b'\r');
        if (byte == b'\n') != after_cr {
            return self.fail(FrameError::InvalidDelimiter);
        }
        if self.buffer.len() == self.direction.max_line() {
            return self.fail(FrameError::TooLong);
        }
        self.buffer.push(byte);
        if byte == b'\n' {
            let complete = std::mem::replace(
                &mut self.buffer,
                Vec::with_capacity(self.direction.max_line()),
            );
            return Ok(Some(complete));
        }
        if self.buffer.len() == self.direction.max_line() {
            return self.fail(FrameError::TooLong);
        }
        Ok(None)
    }

    fn fail(&mut self, error: FrameError) -> Result<Option<Vec<u8>>, FrameError> {
        self.buffer.clear();
        self.closed = true;
        Err(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    TooLong,
    InvalidDelimiter,
    ContainsNul,
    EmptyTagSection,
    MissingCommand,
    InvalidCommand,
    InvalidPrefix,
    ClientPrefix,
    ClientNumeric,
    InvalidParameter,
    TooManyParameters,
    InvalidTagValue,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Tag<'a> {
    key: &'a [u8],
    value: Option<&'a [u8]>,
}

impl<'a> Tag<'a> {
    pub fn key(&self) -> &'a [u8] {
        self.key
    }

    pub fn escaped_value(&self) -> Option<&'a [u8]> {
        self.value
    }

    pub fn decoded_value(&self) -> Result<Option<String>, WireError> {
        let Some(value) = self.value else {
            return Ok(None);
        };
        let mut decoded = Vec::with_capacity(value.len());
        let mut iter = value.iter().copied();
        while let Some(byte) = iter.next() {
            if byte != b'\\' {
                decoded.push(byte);
                continue;
            }
            let Some(escaped) = iter.next() else {
                break;
            };
            decoded.push(match escaped {
                b':' => b';',
                b's' => b' ',
                b'\\' => b'\\',
                b'r' => b'\r',
                b'n' => b'\n',
                other => other,
            });
        }
        if decoded.is_empty() {
            return Ok(None);
        }
        String::from_utf8(decoded)
            .map(Some)
            .map_err(|_| WireError::InvalidTagValue)
    }
}

pub struct Message<'a> {
    direction: Direction,
    tags: BTreeMap<&'a [u8], Tag<'a>>,
    prefix: Option<&'a [u8]>,
    command: &'a [u8],
    params: Vec<&'a [u8]>,
}

impl<'a> Message<'a> {
    pub fn direction(&self) -> Direction {
        self.direction
    }

    pub fn prefix(&self) -> Option<&'a [u8]> {
        self.prefix
    }

    pub fn command(&self) -> &'a [u8] {
        self.command
    }

    pub fn is_command(&self, name: &[u8]) -> bool {
        self.command.eq_ignore_ascii_case(name)
    }

    pub fn params(&self) -> &[&'a [u8]] {
        &self.params
    }

    pub fn tags(&self) -> impl Iterator<Item = Tag<'a>> + '_ {
        self.tags.values().copied()
    }

    pub fn tag(&self, key: &[u8]) -> Option<Tag<'a>> {
        self.tags.get(key).copied()
    }
}

fn trim_spaces(mut bytes: &[u8]) -> &[u8] {
    while bytes.first() == Some(&b' ') {
        bytes = &bytes[1..];
    }
    bytes
}

fn take_word(bytes: &[u8]) -> (&[u8], &[u8]) {
    let end = bytes
        .iter()
        .position(|&byte| byte == b' ')
        .unwrap_or(bytes.len());
    (&bytes[..end], &bytes[end..])
}

fn has_forbidden(bytes: &[u8]) -> bool {
    bytes.iter().any(|&byte| matches!(byte, 0 | b'\r' | b'\n'))
}

fn valid_prefix(prefix: &[u8]) -> bool {
    !prefix.is_empty()
        && prefix.first() != Some(&b':')
        && prefix.iter().all(|&byte| byte > b' ' && byte != 0x7f)
}

fn valid_command(command: &[u8]) -> bool {
    (!command.is_empty() && command.iter().all(u8::is_ascii_alphabetic))
        || (command.len() == 3 && command.iter().all(u8::is_ascii_digit))
}

pub fn parse_line(line: &[u8], direction: Direction) -> Result<Option<Message<'_>>, WireError> {
    if line.len() > direction.max_line() {
        return Err(WireError::TooLong);
    }
    let mut body = line
        .strip_suffix(b"\r\n")
        .ok_or(WireError::InvalidDelimiter)?;
    if body.contains(&0) {
        return Err(WireError::ContainsNul);
    }
    if body.iter().any(|&byte| matches!(byte, b'\r' | b'\n')) {
        return Err(WireError::InvalidDelimiter);
    }
    if body.is_empty() {
        return Ok(None);
    }

    let mut tags = BTreeMap::new();
    if body.first() == Some(&b'@') {
        let (section, rest) = take_word(&body[1..]);
        if section.is_empty() || rest.is_empty() {
            return Err(WireError::EmptyTagSection);
        }
        if section.len() > direction.max_tag_data() {
            return Err(WireError::TooLong);
        }
        for raw in section.split(|&byte| byte == b';') {
            let split = raw.iter().position(|&byte| byte == b'=');
            let (key, value) = match split {
                Some(index) => (&raw[..index], Some(&raw[index + 1..])),
                None => (raw, None),
            };
            if !key.is_empty() {
                tags.insert(
                    key,
                    Tag {
                        key,
                        value: value.filter(|value| !value.is_empty()),
                    },
                );
            }
        }
        body = &rest[1..];
    }
    if body.len() + 2 > MAX_LINE_BYTES {
        return Err(WireError::TooLong);
    }

    body = trim_spaces(body);
    let mut prefix = None;
    if body.first() == Some(&b':') {
        if direction == Direction::Client {
            return Err(WireError::ClientPrefix);
        }
        let (word, rest) = take_word(&body[1..]);
        if !valid_prefix(word) {
            return Err(WireError::InvalidPrefix);
        }
        prefix = Some(word);
        body = trim_spaces(rest);
    }
    let (command, rest) = take_word(body);
    if command.is_empty() {
        return Err(WireError::MissingCommand);
    }
    if !valid_command(command) {
        return Err(WireError::InvalidCommand);
    }
    if direction == Direction::Client && command.iter().all(u8::is_ascii_digit) {
        return Err(WireError::ClientNumeric);
    }

    let mut params = Vec::new();
    body = trim_spaces(rest);
    while !body.is_empty() {
        if let Some(trailing) = body.strip_prefix(b":") {
            params.push(trailing);
            break;
        }
        let (word, rest) = take_word(body);
        params.push(word);
        body = trim_spaces(rest);
    }
    Ok(Some(Message {
        direction,
        tags,
        prefix,
        command,
        params,
    }))
}

pub fn encode_server_line(
    prefix: Option<&[u8]>,
    command: &[u8],
    params: &[&[u8]],
) -> Result<Vec<u8>, WireError> {
    if command.len() > MAX_LINE_BYTES
        || prefix.is_some_and(|value| value.len() > MAX_LINE_BYTES)
        || params
            .iter()
            .take(16)
            .any(|value| value.len() > MAX_LINE_BYTES)
    {
        return Err(WireError::TooLong);
    }
    if !valid_command(command) {
        return Err(WireError::InvalidCommand);
    }
    if params.len() > 15 {
        return Err(WireError::TooManyParameters);
    }
    let mut length = command.len();
    if let Some(prefix) = prefix {
        if !valid_prefix(prefix) {
            return Err(WireError::InvalidPrefix);
        }
        length = length.saturating_add(prefix.len()).saturating_add(2);
    }
    for (index, param) in params.iter().enumerate() {
        if has_forbidden(param) {
            return Err(WireError::InvalidParameter);
        }
        let trailing = param.is_empty() || param[0] == b':' || param.contains(&b' ');
        if trailing && index + 1 != params.len() {
            return Err(WireError::InvalidParameter);
        }
        length = length
            .saturating_add(param.len())
            .saturating_add(1)
            .saturating_add(if trailing { 1 } else { 0 });
    }
    if length.saturating_add(2) > MAX_LINE_BYTES {
        return Err(WireError::TooLong);
    }

    let mut result = Vec::with_capacity(length + 2);
    if let Some(prefix) = prefix {
        result.push(b':');
        result.extend_from_slice(prefix);
        result.push(b' ');
    }
    result.extend(command.iter().map(u8::to_ascii_uppercase));
    for param in params {
        result.push(b' ');
        if param.is_empty() || param[0] == b':' || param.contains(&b' ') {
            result.push(b':');
        }
        result.extend_from_slice(param);
    }
    result.extend_from_slice(b"\r\n");
    Ok(result)
}
