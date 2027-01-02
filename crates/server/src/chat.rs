use crate::{SERVER, fold_nick};
use i2pr_ircd_wire::{Message, encode_server_line, valid_nick};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex};

pub(crate) const QUEUE_CAPACITY: usize = 64;
const MAX_CHANNELS: usize = 128;
const MAX_CHANNELS_PER_CLIENT: usize = 16;
pub(crate) const MAX_CHANNEL_NAME: usize = 50;
pub(crate) const MAX_TOPIC_LEN: usize = 200;
const MAX_AWAY_LEN: usize = 200;
const MAX_NAMES_REPLY_FRAMES: usize = QUEUE_CAPACITY / 2;

pub(crate) type ChatPool = Arc<Mutex<ChatState>>;

#[derive(Default)]
pub(crate) struct ChatState {
    users: BTreeMap<String, User>,
    channels: BTreeMap<String, Channel>,
}

struct User {
    nick: String,
    channels: BTreeSet<String>,
    invites: BTreeSet<String>,
    away: Option<Vec<u8>>,
    out: SyncSender<Vec<u8>>,
    closed: Arc<AtomicBool>,
}

struct Channel {
    name: String,
    members: BTreeSet<String>,
    operators: BTreeSet<String>,
    voiced: BTreeSet<String>,
    topic: Option<Vec<u8>>,
    topic_locked: bool,
    invite_only: bool,
    moderated: bool,
}

impl Channel {
    fn member_prefix(&self, key: &str) -> Option<char> {
        if self.operators.contains(key) {
            Some('@')
        } else if self.voiced.contains(key) {
            Some('+')
        } else {
            None
        }
    }
}

impl User {
    fn enqueue(&self, bytes: &[u8]) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        match self.out.try_send(bytes.to_vec()) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.closed.store(true, Ordering::Release);
            }
        }
    }
}

pub(crate) struct NickLease {
    pool: ChatPool,
    key: String,
}

impl NickLease {
    pub(crate) fn acquire(
        pool: &ChatPool,
        nick: &str,
        out: SyncSender<Vec<u8>>,
        closed: Arc<AtomicBool>,
    ) -> io::Result<Option<Self>> {
        let key = fold_nick(nick);
        let mut state = pool
            .lock()
            .map_err(|_| io::Error::other("chat state unavailable"))?;
        if state.users.contains_key(&key) {
            return Ok(None);
        }
        state.users.insert(
            key.clone(),
            User {
                nick: nick.to_owned(),
                channels: BTreeSet::new(),
                invites: BTreeSet::new(),
                away: None,
                out,
                closed,
            },
        );
        Ok(Some(Self {
            pool: pool.clone(),
            key,
        }))
    }

    pub(crate) fn rename(&mut self, args: &[&[u8]]) -> io::Result<Option<String>> {
        let mut state = self
            .pool
            .lock()
            .map_err(|_| io::Error::other("chat state unavailable"))?;
        let Some(&raw) = args.first().filter(|nick| !nick.is_empty()) else {
            state.reply(&self.key, b"431", &[b"No nickname given"]);
            return Ok(None);
        };
        if args.len() != 1 || !valid_nick(raw) {
            state.reply(
                &self.key,
                b"432",
                &[safe_target(raw), b"Erroneous nickname"],
            );
            return Ok(None);
        }
        let nick = std::str::from_utf8(raw).map_err(io::Error::other)?;
        let new_key = fold_nick(nick);
        let user = state
            .users
            .get(&self.key)
            .ok_or_else(|| io::Error::other("missing nickname ownership"))?;
        if user.nick == nick {
            return Ok(None);
        }
        if new_key != self.key && state.users.contains_key(&new_key) {
            state.reply(&self.key, b"433", &[raw, b"Nickname is already in use"]);
            return Ok(None);
        }
        let mask = prefix(&user.nick);
        let line = encode_server_line(Some(mask.as_bytes()), b"NICK", &[raw])
            .map_err(|_| io::Error::other("invalid nickname output"))?;
        if user.channels.iter().any(|channel_key| {
            !state
                .channels
                .get(channel_key)
                .is_some_and(|channel| channel.members.contains(&self.key))
        }) {
            return Err(io::Error::other("missing channel membership"));
        }
        let mut recipients = BTreeSet::from([new_key.clone()]);
        let mut user = state
            .users
            .remove(&self.key)
            .ok_or_else(|| io::Error::other("missing nickname ownership"))?;
        for channel_key in &user.channels {
            let channel = state
                .channels
                .get_mut(channel_key)
                .ok_or_else(|| io::Error::other("missing channel membership"))?;
            channel.members.remove(&self.key);
            channel.members.insert(new_key.clone());
            if channel.operators.remove(&self.key) {
                channel.operators.insert(new_key.clone());
            }
            if channel.voiced.remove(&self.key) {
                channel.voiced.insert(new_key.clone());
            }
            recipients.extend(channel.members.iter().cloned());
        }
        user.nick = nick.to_owned();
        state.users.insert(new_key.clone(), user);
        self.key = new_key;
        state.fanout(&recipients, None, &line);
        Ok(Some(nick.to_owned()))
    }

    pub(crate) fn dispatch(&self, message: &Message<'_>) -> io::Result<bool> {
        let mut state = self
            .pool
            .lock()
            .map_err(|_| io::Error::other("chat state unavailable"))?;
        let args = message.params();
        if message.is_command(b"JOIN") {
            state.join(&self.key, args);
        } else if message.is_command(b"PART") {
            state.part(&self.key, args);
        } else if message.is_command(b"TOPIC") {
            state.topic(&self.key, args);
        } else if message.is_command(b"NAMES") {
            state.names(&self.key, args);
        } else if message.is_command(b"AWAY") {
            state.away(&self.key, args);
        } else if message.is_command(b"WHOIS") {
            state.whois(&self.key, args);
        } else if message.is_command(b"MODE") {
            state.mode(&self.key, args);
        } else if message.is_command(b"INVITE") {
            state.invite(&self.key, args);
        } else if message.is_command(b"KICK") {
            state.kick(&self.key, args);
        } else if message.is_command(b"PRIVMSG") {
            state.message(&self.key, args, false);
        } else if message.is_command(b"NOTICE") {
            state.message(&self.key, args, true);
        } else {
            return Ok(false);
        }
        Ok(true)
    }
}

impl Drop for NickLease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.pool.lock() {
            state.remove(&self.key);
        }
    }
}

fn channel_name(raw: &[u8]) -> Option<&str> {
    if raw.len() < 2
        || raw.len() > MAX_CHANNEL_NAME
        || raw[0] != b'#'
        || !raw[1..]
            .iter()
            .all(|byte| byte.is_ascii_graphic() && !matches!(*byte, b',' | b':' | b'#'))
    {
        return None;
    }
    std::str::from_utf8(raw).ok()
}

fn safe_target(raw: &[u8]) -> &[u8] {
    if !raw.is_empty()
        && raw.len() <= MAX_CHANNEL_NAME
        && raw
            .iter()
            .all(|byte| byte.is_ascii_graphic() && *byte != b':')
    {
        raw
    } else {
        b"*"
    }
}

fn prefix(nick: &str) -> String {
    format!("{nick}!guest@irc.local")
}

impl ChatState {
    fn reply(&self, key: &str, code: &[u8], args: &[&[u8]]) {
        let Some(user) = self.users.get(key) else {
            return;
        };
        let mut params = Vec::with_capacity(1 + args.len());
        params.push(user.nick.as_bytes());
        params.extend_from_slice(args);
        if let Ok(line) = encode_server_line(Some(SERVER.as_bytes()), code, &params) {
            user.enqueue(&line);
        }
    }

    fn fanout(&self, members: &BTreeSet<String>, exclude: Option<&str>, line: &[u8]) {
        for member in members {
            if exclude != Some(member.as_str())
                && let Some(user) = self.users.get(member)
            {
                user.enqueue(line);
            }
        }
    }

    fn join(&mut self, key: &str, args: &[&[u8]]) {
        let Some(&raw) = args.first() else {
            self.reply(key, b"461", &[b"JOIN", b"Not enough parameters"]);
            return;
        };
        let Some(name) = channel_name(raw).filter(|_| args.len() == 1) else {
            self.reply(key, b"403", &[safe_target(raw), b"No such channel"]);
            return;
        };
        let channel_key = fold_nick(name);
        let Some(user) = self.users.get(key) else {
            return;
        };
        if user.channels.contains(&channel_key) {
            return;
        }
        if user.channels.len() >= MAX_CHANNELS_PER_CLIENT
            || (!self.channels.contains_key(&channel_key) && self.channels.len() >= MAX_CHANNELS)
        {
            self.reply(key, b"405", &[raw, b"Too many channels"]);
            return;
        }
        if let Some(channel) = self.channels.get(&channel_key)
            && channel.invite_only
            && !user.invites.contains(&channel_key)
        {
            self.reply(key, b"473", &[raw, b"Cannot join channel (+i)"]);
            return;
        }
        let mask = prefix(&user.nick);
        let channel = self
            .channels
            .entry(channel_key.clone())
            .or_insert_with(|| Channel {
                name: name.to_owned(),
                members: BTreeSet::new(),
                operators: BTreeSet::from([key.to_owned()]),
                voiced: BTreeSet::new(),
                topic: None,
                topic_locked: false,
                invite_only: false,
                moderated: false,
            });
        channel.members.insert(key.to_owned());
        if let Some(user) = self.users.get_mut(key) {
            user.channels.insert(channel_key.clone());
            user.invites.remove(&channel_key);
        }
        let channel = &self.channels[&channel_key];
        let name = channel.name.as_bytes();
        if let Ok(line) = encode_server_line(Some(mask.as_bytes()), b"JOIN", &[name]) {
            self.fanout(&channel.members, None, &line);
        }
        self.topic_reply(key, channel);
        self.names_reply(key, channel);
    }

    fn topic_reply(&self, key: &str, channel: &Channel) {
        if let Some(topic) = &channel.topic {
            self.reply(key, b"332", &[channel.name.as_bytes(), topic]);
        } else {
            self.reply(key, b"331", &[channel.name.as_bytes(), b"No topic is set"]);
        }
    }

    fn member_channel(&self, key: &str, raw: &[u8]) -> Option<&Channel> {
        let name = channel_name(raw)?;
        self.channels
            .get(&fold_nick(name))
            .filter(|channel| channel.members.contains(key))
    }

    fn topic(&mut self, key: &str, args: &[&[u8]]) {
        let Some(&raw) = args.first() else {
            self.reply(key, b"461", &[b"TOPIC", b"Not enough parameters"]);
            return;
        };
        if args.len() > 2 {
            self.reply(key, b"461", &[b"TOPIC", b"Invalid parameters"]);
            return;
        }
        let Some(channel) = self.member_channel(key, raw) else {
            self.reply(key, b"403", &[safe_target(raw), b"No such channel"]);
            return;
        };
        let Some(&topic) = args.get(1) else {
            self.topic_reply(key, channel);
            return;
        };
        if channel.topic_locked && !channel.operators.contains(key) {
            self.reply(
                key,
                b"482",
                &[channel.name.as_bytes(), b"You're not channel operator"],
            );
            return;
        }
        if topic.len() > MAX_TOPIC_LEN {
            self.reply(key, b"417", &[b"Topic too long"]);
            return;
        }
        let Some(user) = self.users.get(key) else {
            return;
        };
        let mask = prefix(&user.nick);
        let Ok(line) = encode_server_line(
            Some(mask.as_bytes()),
            b"TOPIC",
            &[channel.name.as_bytes(), topic],
        ) else {
            self.reply(key, b"417", &[b"Input line too long"]);
            return;
        };
        let channel_key = fold_nick(&channel.name);
        if let Some(channel) = self.channels.get_mut(&channel_key) {
            channel.topic = (!topic.is_empty()).then(|| topic.to_vec());
        }
        self.fanout(&self.channels[&channel_key].members, None, &line);
    }

    fn names_rows(&self, channel: &Channel) -> Vec<String> {
        let mut rows = Vec::new();
        let mut names = String::new();
        for member in &channel.members {
            if let Some(user) = self.users.get(member) {
                let prefix = channel.member_prefix(member);
                if names.len() + user.nick.len() + 1 + usize::from(prefix.is_some()) > 350 {
                    rows.push(std::mem::take(&mut names));
                }
                if !names.is_empty() {
                    names.push(' ');
                }
                if let Some(prefix) = prefix {
                    names.push(prefix);
                }
                names.push_str(&user.nick);
            }
        }
        if !names.is_empty() {
            rows.push(names);
        }
        rows
    }

    fn names_reply(&self, key: &str, channel: &Channel) {
        for names in self.names_rows(channel) {
            self.reply(
                key,
                b"353",
                &[b"@", channel.name.as_bytes(), names.as_bytes()],
            );
        }
        self.reply(
            key,
            b"366",
            &[channel.name.as_bytes(), b"End of NAMES list"],
        );
    }

    fn names(&self, key: &str, args: &[&[u8]]) {
        match args {
            [] => {
                let Some(user) = self.users.get(key) else {
                    return;
                };
                let mut rows = Vec::new();
                for channel_key in &user.channels {
                    let channel = &self.channels[channel_key];
                    for names in self.names_rows(channel) {
                        if rows.len() >= MAX_NAMES_REPLY_FRAMES - 1 {
                            self.reply(key, b"416", &[b"NAMES", b"Too many matches"]);
                            self.reply(key, b"366", &[b"*", b"End of NAMES list"]);
                            return;
                        }
                        rows.push((channel.name.as_bytes(), names));
                    }
                }
                for (name, names) in rows {
                    self.reply(key, b"353", &[b"@", name, names.as_bytes()]);
                }
                self.reply(key, b"366", &[b"*", b"End of NAMES list"]);
            }
            [raw] => {
                if let Some(channel) = self.member_channel(key, raw) {
                    self.names_reply(key, channel);
                } else {
                    self.reply(key, b"366", &[safe_target(raw), b"End of NAMES list"]);
                }
            }
            _ => self.reply(key, b"461", &[b"NAMES", b"Invalid parameters"]),
        }
    }

    fn away(&mut self, key: &str, args: &[&[u8]]) {
        if args.len() > 1 {
            self.reply(key, b"461", &[b"AWAY", b"Invalid parameters"]);
            return;
        }
        let reason = args.first().copied().filter(|reason| !reason.is_empty());
        if reason.is_some_and(|reason| reason.len() > MAX_AWAY_LEN) {
            self.reply(key, b"417", &[b"Away message too long"]);
            return;
        }
        if let Some(user) = self.users.get_mut(key) {
            user.away = reason.map(<[u8]>::to_vec);
        }
        if reason.is_some() {
            self.reply(key, b"306", &[b"You have been marked as being away"]);
        } else {
            self.reply(key, b"305", &[b"You are no longer marked as being away"]);
        }
    }

    fn whois(&self, key: &str, args: &[&[u8]]) {
        let Some(&raw) = args.first().filter(|nick| !nick.is_empty()) else {
            self.reply(key, b"431", &[b"No nickname given"]);
            return;
        };
        if args.len() != 1 {
            self.reply(key, b"461", &[b"WHOIS", b"Invalid parameters"]);
            return;
        }
        let target = std::str::from_utf8(raw)
            .ok()
            .filter(|nick| valid_nick(nick.as_bytes()))
            .and_then(|nick| self.users.get(&fold_nick(nick)));
        let Some(target) = target else {
            self.reply(key, b"401", &[safe_target(raw), b"No such nick"]);
            self.reply(key, b"318", &[safe_target(raw), b"End of WHOIS list"]);
            return;
        };
        let nick = target.nick.as_bytes();
        self.reply(
            key,
            b"311",
            &[nick, b"guest", b"irc.local", b"*", b"IRC user"],
        );
        self.reply(key, b"312", &[nick, b"irc.local", b"IRC server"]);
        if let Some(requester) = self.users.get(key) {
            for channel_key in requester.channels.intersection(&target.channels) {
                if let Some(channel) = self.channels.get(channel_key) {
                    let name = if let Some(prefix) = channel.member_prefix(&fold_nick(&target.nick))
                    {
                        format!("{prefix}{}", channel.name)
                    } else {
                        channel.name.clone()
                    };
                    self.reply(key, b"319", &[nick, name.as_bytes()]);
                }
            }
        }
        if let Some(reason) = &target.away {
            self.reply(key, b"301", &[nick, reason]);
        }
        self.reply(key, b"318", &[nick, b"End of WHOIS list"]);
    }

    fn mode(&mut self, key: &str, args: &[&[u8]]) {
        let Some(&raw) = args.first() else {
            self.reply(key, b"461", &[b"MODE", b"Not enough parameters"]);
            return;
        };
        let Some(channel) = self.member_channel(key, raw) else {
            self.reply(key, b"403", &[safe_target(raw), b"No such channel"]);
            return;
        };
        let Some(&mode) = args.get(1) else {
            let mut flags = b"+ns".to_vec();
            for (enabled, flag) in [
                (channel.topic_locked, b't'),
                (channel.invite_only, b'i'),
                (channel.moderated, b'm'),
            ] {
                if enabled {
                    flags.push(flag);
                }
            }
            self.reply(key, b"324", &[channel.name.as_bytes(), &flags]);
            return;
        };
        if !channel.operators.contains(key) {
            self.reply(
                key,
                b"482",
                &[channel.name.as_bytes(), b"You're not channel operator"],
            );
            return;
        }
        let channel_key = fold_nick(&channel.name);
        let Some(sender) = self.users.get(key) else {
            return;
        };
        let mask = prefix(&sender.nick);
        let (target_key, target_nick) = match mode {
            b"+t" | b"-t" | b"+i" | b"-i" | b"+m" | b"-m" if args.len() == 2 => (None, None),
            b"+o" | b"-o" | b"+v" | b"-v" if args.len() == 3 => {
                let raw_nick = args[2];
                let Some(nick) = std::str::from_utf8(raw_nick)
                    .ok()
                    .filter(|nick| valid_nick(nick.as_bytes()))
                else {
                    self.reply(key, b"461", &[b"MODE", b"Invalid parameters"]);
                    return;
                };
                let target = fold_nick(nick);
                let Some(member) = self
                    .users
                    .get(&target)
                    .filter(|_| channel.members.contains(&target))
                else {
                    self.reply(
                        key,
                        b"441",
                        &[
                            raw_nick,
                            channel.name.as_bytes(),
                            b"They aren't on that channel",
                        ],
                    );
                    return;
                };
                (Some(target), Some(member.nick.as_bytes()))
            }
            b"+t" | b"-t" | b"+i" | b"-i" | b"+m" | b"-m" | b"+o" | b"-o" | b"+v" | b"-v" => {
                self.reply(key, b"461", &[b"MODE", b"Invalid parameters"]);
                return;
            }
            [b'+' | b'-', flag] if flag.is_ascii_alphabetic() => {
                self.reply(key, b"472", &[&[*flag], b"Mode change not supported"]);
                return;
            }
            _ => {
                self.reply(key, b"461", &[b"MODE", b"Single mode change required"]);
                return;
            }
        };
        let mut params = vec![channel.name.as_bytes(), mode];
        if let Some(nick) = target_nick {
            params.push(nick);
        }
        let Ok(line) = encode_server_line(Some(mask.as_bytes()), b"MODE", &params) else {
            self.reply(key, b"417", &[b"Input line too long"]);
            return;
        };
        let enabled = mode[0] == b'+';
        let Some(channel) = self.channels.get_mut(&channel_key) else {
            return;
        };
        let changed = if let Some(target) = target_key {
            let members = if mode[1] == b'v' {
                &mut channel.voiced
            } else {
                &mut channel.operators
            };
            if enabled {
                members.insert(target)
            } else {
                members.remove(&target)
            }
        } else {
            let flag = match mode[1] {
                b'i' => &mut channel.invite_only,
                b'm' => &mut channel.moderated,
                _ => &mut channel.topic_locked,
            };
            let changed = *flag != enabled;
            *flag = enabled;
            changed
        };
        if changed {
            if mode == b"-i" {
                self.clear_invites(&channel_key);
            }
            self.fanout(&self.channels[&channel_key].members, None, &line);
        }
    }

    fn invite(&mut self, key: &str, args: &[&[u8]]) {
        let [raw_nick, raw_channel] = args else {
            self.reply(
                key,
                b"461",
                &[b"INVITE", b"Exactly two parameters required"],
            );
            return;
        };
        let Some(nick) = std::str::from_utf8(raw_nick)
            .ok()
            .filter(|nick| valid_nick(nick.as_bytes()))
        else {
            self.reply(key, b"461", &[b"INVITE", b"Invalid parameters"]);
            return;
        };
        let Some(channel) = self.member_channel(key, raw_channel) else {
            self.reply(key, b"403", &[safe_target(raw_channel), b"No such channel"]);
            return;
        };
        if channel.invite_only && !channel.operators.contains(key) {
            self.reply(
                key,
                b"482",
                &[channel.name.as_bytes(), b"You're not channel operator"],
            );
            return;
        }
        let target = fold_nick(nick);
        let Some(recipient) = self
            .users
            .get(&target)
            .filter(|user| !user.closed.load(Ordering::Acquire))
        else {
            self.reply(key, b"401", &[raw_nick, b"No such nick"]);
            return;
        };
        if channel.members.contains(&target) {
            self.reply(
                key,
                b"443",
                &[
                    recipient.nick.as_bytes(),
                    channel.name.as_bytes(),
                    b"is already on channel",
                ],
            );
            return;
        }
        let Some(sender) = self.users.get(key) else {
            return;
        };
        let channel_name = channel.name.clone();
        let channel_key = fold_nick(&channel_name);
        let invite_only = channel.invite_only;
        let target_nick = recipient.nick.clone();
        let mask = prefix(&sender.nick);
        let Ok(line) = encode_server_line(
            Some(mask.as_bytes()),
            b"INVITE",
            &[target_nick.as_bytes(), channel_name.as_bytes()],
        ) else {
            self.reply(key, b"417", &[b"Input line too long"]);
            return;
        };
        let Some(recipient) = self.users.get_mut(&target) else {
            return;
        };
        recipient.enqueue(&line);
        if recipient.closed.load(Ordering::Acquire) {
            self.reply(key, b"401", &[raw_nick, b"No such nick"]);
            return;
        }
        // Only existing channels can grant an invitation, so each active user
        // holds at most MAX_CHANNELS unique grants. Renaming moves the User.
        if invite_only {
            recipient.invites.insert(channel_key);
        }
        let away = recipient.away.clone();
        self.reply(
            key,
            b"341",
            &[target_nick.as_bytes(), channel_name.as_bytes()],
        );
        if let Some(reason) = away {
            self.reply(key, b"301", &[target_nick.as_bytes(), &reason]);
        }
    }

    fn kick(&mut self, key: &str, args: &[&[u8]]) {
        let [raw, raw_nick, reason @ ..] = args else {
            self.reply(key, b"461", &[b"KICK", b"Not enough parameters"]);
            return;
        };
        if reason.len() > 1 {
            self.reply(key, b"461", &[b"KICK", b"Invalid parameters"]);
            return;
        }
        let Some(channel) = self.member_channel(key, raw) else {
            self.reply(key, b"403", &[safe_target(raw), b"No such channel"]);
            return;
        };
        if !channel.operators.contains(key) {
            self.reply(
                key,
                b"482",
                &[channel.name.as_bytes(), b"You're not channel operator"],
            );
            return;
        }
        let Some(nick) = std::str::from_utf8(raw_nick)
            .ok()
            .filter(|nick| valid_nick(nick.as_bytes()))
        else {
            self.reply(key, b"461", &[b"KICK", b"Invalid parameters"]);
            return;
        };
        let target = fold_nick(nick);
        let Some(member) = self
            .users
            .get(&target)
            .filter(|_| channel.members.contains(&target))
        else {
            self.reply(
                key,
                b"441",
                &[
                    raw_nick,
                    channel.name.as_bytes(),
                    b"They aren't on that channel",
                ],
            );
            return;
        };
        let Some(sender) = self.users.get(key) else {
            return;
        };
        let mask = prefix(&sender.nick);
        let reason = reason.first().copied().unwrap_or(sender.nick.as_bytes());
        let Ok(line) = encode_server_line(
            Some(mask.as_bytes()),
            b"KICK",
            &[channel.name.as_bytes(), member.nick.as_bytes(), reason],
        ) else {
            self.reply(key, b"417", &[b"Input line too long"]);
            return;
        };
        let channel_key = fold_nick(&channel.name);
        self.fanout(&channel.members, None, &line);
        self.remove_membership(&target, &channel_key);
    }

    fn part(&mut self, key: &str, args: &[&[u8]]) {
        let Some(&raw) = args.first() else {
            self.reply(key, b"461", &[b"PART", b"Not enough parameters"]);
            return;
        };
        let Some(name) = channel_name(raw).filter(|_| args.len() <= 2) else {
            self.reply(key, b"403", &[safe_target(raw), b"No such channel"]);
            return;
        };
        let channel_key = fold_nick(name);
        let Some(channel) = self.channels.get(&channel_key) else {
            self.reply(key, b"403", &[raw, b"No such channel"]);
            return;
        };
        if !channel.members.contains(key) {
            self.reply(key, b"442", &[raw, b"You're not on that channel"]);
            return;
        }
        let Some(user) = self.users.get(key) else {
            return;
        };
        let mask = prefix(&user.nick);
        let mut params = vec![channel.name.as_bytes()];
        if let Some(reason) = args.get(1) {
            params.push(reason);
        }
        let Ok(line) = encode_server_line(Some(mask.as_bytes()), b"PART", &params) else {
            self.reply(key, b"417", &[b"Input line too long"]);
            return;
        };
        self.fanout(&channel.members, None, &line);
        self.remove_membership(key, &channel_key);
    }

    fn message(&self, key: &str, args: &[&[u8]], notice: bool) {
        let reject = |code: &[u8], params: &[&[u8]]| {
            if !notice {
                self.reply(key, code, params);
            }
        };
        let Some(&target) = args.first().filter(|target| !target.is_empty()) else {
            reject(b"411", &[b"No recipient given"]);
            return;
        };
        let Some(&body) = args.get(1).filter(|body| !body.is_empty()) else {
            reject(b"412", &[b"No text to send"]);
            return;
        };
        if args.len() != 2 {
            reject(b"461", &[b"PRIVMSG", b"Invalid parameters"]);
            return;
        }
        let Some(sender) = self.users.get(key) else {
            return;
        };
        let mask = prefix(&sender.nick);
        let command: &[u8] = if notice { b"NOTICE" } else { b"PRIVMSG" };
        if target.starts_with(b"#") {
            let Some(name) = channel_name(target) else {
                reject(b"403", &[safe_target(target), b"No such channel"]);
                return;
            };
            let Some(channel) = self.channels.get(&fold_nick(name)) else {
                reject(b"403", &[target, b"No such channel"]);
                return;
            };
            if !channel.members.contains(key)
                || (channel.moderated && channel.member_prefix(key).is_none())
            {
                reject(b"404", &[target, b"Cannot send to channel"]);
                return;
            }
            match encode_server_line(
                Some(mask.as_bytes()),
                command,
                &[channel.name.as_bytes(), body],
            ) {
                Ok(line) => self.fanout(&channel.members, Some(key), &line),
                Err(_) => reject(b"417", &[b"Input line too long"]),
            }
        } else {
            let recipient = std::str::from_utf8(target)
                .ok()
                .filter(|nick| nick.is_ascii() && nick.len() <= 30)
                .and_then(|nick| self.users.get(&fold_nick(nick)));
            let Some(recipient) = recipient else {
                reject(b"401", &[safe_target(target), b"No such nick"]);
                return;
            };
            match encode_server_line(
                Some(mask.as_bytes()),
                command,
                &[recipient.nick.as_bytes(), body],
            ) {
                Ok(line) => {
                    recipient.enqueue(&line);
                    if !notice && let Some(reason) = &recipient.away {
                        self.reply(key, b"301", &[recipient.nick.as_bytes(), reason]);
                    }
                }
                Err(_) => reject(b"417", &[b"Input line too long"]),
            }
        }
    }

    fn clear_invites(&mut self, channel_key: &str) {
        for user in self.users.values_mut() {
            user.invites.remove(channel_key);
        }
    }

    fn remove_membership(&mut self, key: &str, channel_key: &str) {
        if let Some(user) = self.users.get_mut(key) {
            user.channels.remove(channel_key);
            user.invites.remove(channel_key);
        }
        if let Some(channel) = self.channels.get_mut(channel_key) {
            channel.members.remove(key);
            channel.operators.remove(key);
            channel.voiced.remove(key);
            if channel.members.is_empty() {
                self.channels.remove(channel_key);
                self.clear_invites(channel_key);
            }
        }
    }

    fn remove(&mut self, key: &str) {
        let Some(user) = self.users.remove(key) else {
            return;
        };
        let mut recipients = BTreeSet::new();
        for channel_key in user.channels {
            if let Some(channel) = self.channels.get(&channel_key) {
                recipients.extend(
                    channel
                        .members
                        .iter()
                        .filter(|member| member.as_str() != key)
                        .cloned(),
                );
            }
            self.remove_membership(key, &channel_key);
        }
        if let Ok(line) = encode_server_line(
            Some(prefix(&user.nick).as_bytes()),
            b"QUIT",
            &[b"Client disconnected"],
        ) {
            self.fanout(&recipients, None, &line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    #[test]
    fn full_queue_marks_only_slow_session_closed() {
        let (out, rx) = sync_channel(QUEUE_CAPACITY);
        let closed = Arc::new(AtomicBool::new(false));
        let slow = User {
            nick: "slow".into(),
            channels: BTreeSet::new(),
            invites: BTreeSet::new(),
            away: None,
            out,
            closed: closed.clone(),
        };
        for _ in 0..QUEUE_CAPACITY {
            slow.enqueue(b"PING x\r\n");
        }
        assert!(!closed.load(Ordering::Acquire));
        slow.enqueue(b"PING y\r\n");
        assert!(closed.load(Ordering::Acquire));
        assert_eq!(rx.try_iter().count(), QUEUE_CAPACITY);
        slow.enqueue(b"PING z\r\n");
        assert!(rx.try_recv().is_err());
    }
    #[test]
    fn aggregate_names_refuses_oversized_snapshot_before_enqueueing_rows() {
        let (out, rx) = sync_channel(QUEUE_CAPACITY);
        let closed = Arc::new(AtomicBool::new(false));
        let mut state = ChatState::default();
        let channel_keys: BTreeSet<_> = (0..MAX_CHANNELS_PER_CLIENT)
            .map(|index| format!("#channel{index}"))
            .collect();
        let member_keys: BTreeSet<_> = (0..16)
            .map(|index| format!("member{index:02}{}", "x".repeat(22)))
            .collect();
        for nick in &member_keys {
            state.users.insert(
                nick.clone(),
                User {
                    nick: nick.clone(),
                    channels: channel_keys.clone(),
                    invites: BTreeSet::new(),
                    away: None,
                    out: out.clone(),
                    closed: closed.clone(),
                },
            );
        }
        for channel in &channel_keys {
            state.channels.insert(
                channel.clone(),
                Channel {
                    name: channel.clone(),
                    members: member_keys.clone(),
                    operators: BTreeSet::new(),
                    voiced: BTreeSet::new(),
                    topic: None,
                    topic_locked: false,
                    invite_only: false,
                    moderated: false,
                },
            );
        }
        let first = member_keys.first().unwrap();
        state.names(first, &[]);
        let replies: Vec<_> = rx.try_iter().collect();
        assert_eq!(replies.len(), 2);
        assert!(replies[0].starts_with(b":irc.local 416 "));
        assert!(replies[1].starts_with(b":irc.local 366 "));
        assert!(!closed.load(Ordering::Acquire));
    }

    #[test]
    fn full_target_queue_does_not_block_other_owner_and_cleanup_releases_membership() {
        let pool = Arc::new(Mutex::new(ChatState::default()));
        let (slow_out, slow_rx) = sync_channel(QUEUE_CAPACITY);
        let slow_closed = Arc::new(AtomicBool::new(false));
        let slow = NickLease::acquire(&pool, "Slow", slow_out, slow_closed.clone())
            .unwrap()
            .unwrap();
        let (fast_out, fast_rx) = sync_channel(QUEUE_CAPACITY);
        let fast_closed = Arc::new(AtomicBool::new(false));
        let fast = NickLease::acquire(&pool, "Fast", fast_out, fast_closed.clone())
            .unwrap()
            .unwrap();
        let dispatch = |owner: &NickLease, input: &[u8]| {
            let message = i2pr_ircd_wire::parse_line(input, i2pr_ircd_wire::Direction::Client)
                .unwrap()
                .unwrap();
            assert!(owner.dispatch(&message).unwrap());
        };
        dispatch(&slow, b"JOIN #shared\r\n");
        dispatch(&fast, b"JOIN #shared\r\n");
        slow_rx.try_iter().for_each(drop);
        fast_rx.try_iter().for_each(drop);
        for _ in 0..=QUEUE_CAPACITY {
            dispatch(&fast, b"PRIVMSG Slow x\r\n");
        }
        assert!(slow_closed.load(Ordering::Acquire));
        assert!(!fast_closed.load(Ordering::Acquire));
        assert_eq!(slow_rx.try_iter().count(), QUEUE_CAPACITY);
        drop(slow);
        assert_eq!(
            fast_rx.try_recv().unwrap().as_slice(),
            b":Slow!guest@irc.local QUIT :Client disconnected\r\n"
        );
        let (replacement_out, _replacement_rx) = sync_channel(QUEUE_CAPACITY);
        let _replacement = NickLease::acquire(
            &pool,
            "sLOW",
            replacement_out,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap()
        .unwrap();
        let state = pool.lock().unwrap();
        assert!(state.users["slow"].channels.is_empty());
        assert_eq!(state.channels["#shared"].members.len(), 1);
        assert!(state.channels["#shared"].members.contains("fast"));
    }
}
