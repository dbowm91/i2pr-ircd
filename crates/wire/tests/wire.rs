use i2pr_ircd_wire::{
    Direction, FrameError, Framer, MAX_CLIENT_LINE_BYTES, MAX_LINE_BYTES, MAX_SERVER_LINE_BYTES,
    WireError, encode_server_line, parse_line,
};

fn command_line_at_limit() -> Vec<u8> {
    let mut line = b"PRIVMSG #chat :".to_vec();
    line.resize(MAX_LINE_BYTES - 2, b'x');
    line.extend_from_slice(b"\r\n");
    line
}

#[test]
fn ordinary_lines_preserve_parameter_bytes_and_spaces() {
    let input = b"privmsg  #chat  :two spaces  and \xff\r\n";
    let message = parse_line(input, Direction::Client).unwrap().unwrap();
    assert!(message.is_command(b"PRIVMSG"));
    assert_eq!(message.command(), b"privmsg");
    assert_eq!(
        message.params(),
        &[b"#chat".as_slice(), b"two spaces  and \xff"]
    );
    assert!(message.prefix().is_none());
    assert!(parse_line(b"\r\n", Direction::Client).unwrap().is_none());

    let message = parse_line(b"TOPIC #chat :\r\n", Direction::Client)
        .unwrap()
        .unwrap();
    assert_eq!(message.params(), &[b"#chat".as_slice(), b""]);
    let message = parse_line(b"PRIVMSG #chat ::-)\r\n", Direction::Client)
        .unwrap()
        .unwrap();
    assert_eq!(message.params(), &[b"#chat".as_slice(), b":-)"]);
}

#[test]
fn server_ingress_accepts_prefix_and_numeric_but_clients_cannot_spoof_them() {
    let line = b":logical.example 001 alice :Welcome\r\n";
    let message = parse_line(line, Direction::Server).unwrap().unwrap();
    assert_eq!(message.prefix(), Some(b"logical.example".as_slice()));
    assert_eq!(message.command(), b"001");
    assert!(matches!(
        parse_line(line, Direction::Client),
        Err(WireError::ClientPrefix)
    ));
    assert!(matches!(
        parse_line(b"001 alice :Welcome\r\n", Direction::Client),
        Err(WireError::ClientNumeric)
    ));
    assert!(matches!(
        parse_line(b"N1CK alice\r\n", Direction::Client),
        Err(WireError::InvalidCommand)
    ));
}

#[test]
fn raw_line_bound_includes_terminator_and_rejects_instead_of_truncating() {
    let mut line = command_line_at_limit();
    assert_eq!(line.len(), MAX_LINE_BYTES);
    assert!(parse_line(&line, Direction::Client).is_ok());
    line.insert(MAX_LINE_BYTES - 2, b'x');
    assert!(matches!(
        parse_line(&line, Direction::Client),
        Err(WireError::TooLong)
    ));
}

#[test]
fn tags_have_separate_client_and_server_limits() {
    let mut prefix = b"@key=".to_vec();
    prefix.resize(4095, b'x');
    prefix.push(b' ');
    let mut line = prefix.clone();
    line.extend(command_line_at_limit());
    assert_eq!(line.len(), MAX_CLIENT_LINE_BYTES);
    let message = parse_line(&line, Direction::Client).unwrap().unwrap();
    assert_eq!(
        message.tag(b"key").unwrap().escaped_value().unwrap().len(),
        4090
    );

    let mut too_many_tags = prefix;
    too_many_tags.insert(4095, b'x');
    too_many_tags.extend_from_slice(b"PING x\r\n");
    assert!(matches!(
        parse_line(&too_many_tags, Direction::Client),
        Err(WireError::TooLong)
    ));
    assert!(parse_line(&too_many_tags, Direction::Server).is_ok());

    let mut server = b"@server-tag=".to_vec();
    server.resize(8190, b'x');
    server.push(b' ');
    server.extend(command_line_at_limit());
    assert_eq!(server.len(), MAX_SERVER_LINE_BYTES);
    assert!(parse_line(&server, Direction::Server).is_ok());
    server.insert(8190, b'x');
    assert!(matches!(
        parse_line(&server, Direction::Server),
        Err(WireError::TooLong)
    ));
}

#[test]
fn tags_are_opaque_case_sensitive_and_duplicate_keys_are_last_wins() {
    let bytes = b"@x=one;X=other;x=last;empty=;missing;weird?key=v;invalid=\xff;esc=a\\:b\\sc\\\\d\\re\\nf\\q\\ PING test\r\n";
    let message = parse_line(bytes, Direction::Client).unwrap().unwrap();

    assert_eq!(
        message
            .tag(b"x")
            .unwrap()
            .decoded_value()
            .unwrap()
            .as_deref(),
        Some("last")
    );
    assert_eq!(
        message
            .tag(b"X")
            .unwrap()
            .decoded_value()
            .unwrap()
            .as_deref(),
        Some("other")
    );
    assert_eq!(message.tags().count(), 7);
    assert_eq!(
        message.tag(b"empty").unwrap().decoded_value().unwrap(),
        None
    );
    assert_eq!(
        message.tag(b"missing").unwrap().decoded_value().unwrap(),
        None
    );
    assert_eq!(
        message
            .tag(b"weird?key")
            .unwrap()
            .decoded_value()
            .unwrap()
            .as_deref(),
        Some("v")
    );
    assert_eq!(
        message.tag(b"invalid").unwrap().decoded_value(),
        Err(WireError::InvalidTagValue)
    );
    assert_eq!(
        message
            .tag(b"esc")
            .unwrap()
            .decoded_value()
            .unwrap()
            .as_deref(),
        Some("a;b c\\d\re\nfq")
    );
}

#[test]
fn parser_rejects_delimiter_and_control_injection() {
    for line in [
        b"PING a\n".as_slice(),
        b"PING a\r".as_slice(),
        b"PING a\r\nOPER b\r\n".as_slice(),
        b"PING a\nb\r\n".as_slice(),
    ] {
        assert!(matches!(
            parse_line(line, Direction::Client),
            Err(WireError::InvalidDelimiter)
        ));
    }
    assert!(matches!(
        parse_line(b"PING a\0b\r\n", Direction::Client),
        Err(WireError::ContainsNul)
    ));
    assert!(matches!(
        parse_line(b"@tag\r\n", Direction::Client),
        Err(WireError::EmptyTagSection)
    ));
    assert!(matches!(
        parse_line(b":prefix\r\n", Direction::Server),
        Err(WireError::MissingCommand)
    ));
}

#[test]
fn parser_reads_legacy_extra_parameters_but_encoder_limits_output() {
    let mut many = b"COMMAND".to_vec();
    for _ in 0..20 {
        many.extend_from_slice(b" x");
    }
    many.extend_from_slice(b"\r\n");
    let message = parse_line(&many, Direction::Client).unwrap().unwrap();
    assert_eq!(message.params().len(), 20);
    let params = [b"x".as_slice(); 16];
    assert_eq!(
        encode_server_line(None, b"COMMAND", &params),
        Err(WireError::TooManyParameters)
    );
}

#[test]
fn encoder_round_trips_parameters_without_wire_injection() {
    let line = encode_server_line(
        Some(b"nick!user@hidden"),
        b"privmsg",
        &[b"#chat", b":hello  there \xff"],
    )
    .unwrap();
    assert_eq!(
        line.as_slice(),
        b":nick!user@hidden PRIVMSG #chat ::hello  there \xff\r\n"
    );
    let message = parse_line(&line, Direction::Server).unwrap().unwrap();
    assert_eq!(
        message.params(),
        &[b"#chat".as_slice(), b":hello  there \xff"]
    );
    assert_eq!(
        encode_server_line(Some(b"bad host"), b"PING", &[b"x"]),
        Err(WireError::InvalidPrefix)
    );
    assert_eq!(
        encode_server_line(None, b"PING", &[b"x\r\nOPER y"]),
        Err(WireError::InvalidParameter)
    );
    assert_eq!(
        encode_server_line(None, b"PING", &[b"has spaces", b"x"]),
        Err(WireError::InvalidParameter)
    );
    assert_eq!(
        encode_server_line(None, b"PING", &[&[b'x'; 512]]),
        Err(WireError::TooLong)
    );
}

#[test]
fn framer_yields_each_complete_frame_across_single_byte_chunks() {
    let mut framer = Framer::new(Direction::Client);
    let mut lines = Vec::new();
    for byte in b"PING one\r\n\r\nPING two\r\n" {
        if let Some(line) = framer.push(*byte).unwrap() {
            lines.push(line);
        }
        assert!(framer.buffered_len() <= MAX_CLIENT_LINE_BYTES);
    }
    assert_eq!(
        lines,
        vec![
            b"PING one\r\n".to_vec(),
            b"\r\n".to_vec(),
            b"PING two\r\n".to_vec()
        ]
    );
    assert_eq!(framer.buffered_len(), 0);
}

#[test]
fn framer_never_reinterprets_tail_after_bad_or_overlong_frame() {
    let mut framer = Framer::new(Direction::Client);
    assert_eq!(framer.push(b'\n'), Err(FrameError::InvalidDelimiter));
    assert_eq!(framer.push(b'P'), Err(FrameError::Closed));

    let mut framer = Framer::new(Direction::Client);
    for _ in 0..MAX_CLIENT_LINE_BYTES - 1 {
        assert!(framer.push(b'x').unwrap().is_none());
    }
    assert_eq!(framer.push(b'x'), Err(FrameError::TooLong));
    assert_eq!(framer.buffered_len(), 0);
    assert_eq!(framer.push(b'P'), Err(FrameError::Closed));

    let mut framer = Framer::new(Direction::Client);
    framer.push(b'\r').unwrap();
    assert_eq!(framer.push(b'P'), Err(FrameError::InvalidDelimiter));
    let mut framer = Framer::new(Direction::Client);
    assert_eq!(framer.push(0), Err(FrameError::ContainsNul));
}

#[test]
fn framer_accepts_exact_maximum_tagged_frame() {
    let mut line = b"@x=".to_vec();
    line.resize(4095, b'x');
    line.push(b' ');
    line.extend(command_line_at_limit());
    assert_eq!(line.len(), MAX_CLIENT_LINE_BYTES);
    let mut framer = Framer::new(Direction::Client);
    for &byte in &line[..line.len() - 1] {
        assert!(framer.push(byte).unwrap().is_none());
    }
    assert_eq!(framer.push(b'\n').unwrap(), Some(line));
}
