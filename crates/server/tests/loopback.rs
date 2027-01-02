use i2pr_ircd_server::{IngressMetadata, Limits, Server};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

fn connect(addr: SocketAddr) -> BufReader<TcpStream> {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    BufReader::new(stream)
}

fn send(client: &mut BufReader<TcpStream>, data: &[u8]) {
    client.get_mut().write_all(data).unwrap();
}

fn line(client: &mut BufReader<TcpStream>) -> String {
    let mut line = String::new();
    assert!(client.read_line(&mut line).unwrap() > 0);
    assert!(line.ends_with("\r\n"));
    line
}

fn welcomed(client: &mut BufReader<TcpStream>, name: &str) {
    for code in ["001", "002", "003", "004", "005", "422"] {
        let reply = line(client);
        assert!(
            reply.starts_with(&format!(":irc.local {code} {name} ")),
            "{reply}"
        );
        if code == "004" {
            assert!(reply.ends_with(" IRC - nostimv\r\n"), "{reply}");
        } else if code == "005" {
            assert!(reply.contains(" CHANMODES=,,,nstim "), "{reply}");
            assert!(reply.contains(" PREFIX=(ov)@+ "), "{reply}");
        }
        for private in [
            "127.0.0.1",
            "localhost",
            "secret-realname",
            "secret-user",
            "i2pr-ircd",
        ] {
            assert!(!reply.contains(private), "{reply}");
        }
    }
}

fn register(client: &mut BufReader<TcpStream>, nick: &str) {
    send(
        client,
        format!("NICK {nick}\r\nUSER secret-user 0 * :secret-realname\r\n").as_bytes(),
    );
}

fn closed(client: &mut BufReader<TcpStream>) {
    let result = client.read(&mut [0u8; 1]);
    match result {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("expected closed connection: {other:?}"),
    }
}

#[test]
fn split_and_coalesced_registration_with_cap() {
    let server = Server::bind(0, Limits::default()).unwrap();
    assert!(server.local_addr().ip().is_loopback());
    let mut client = connect(server.local_addr());
    send(&mut client, b"CAP LS 302\r");
    send(
        &mut client,
        b"\nNICK Guest\r\nUSER secret-user 0 * :secret-realname\r\nPING :guard\r\n",
    );
    assert_eq!(line(&mut client), ":irc.local CAP * LS :\r\n");
    assert_eq!(line(&mut client), "PONG irc.local guard\r\n");
    send(&mut client, b"CAP END\r\nPING :after\r\nWHO Guest\r\n");
    welcomed(&mut client, "Guest");
    assert_eq!(line(&mut client), "PONG irc.local after\r\n");
    assert_eq!(
        line(&mut client),
        ":irc.local 421 Guest WHO :Unknown command\r\n"
    );
    send(&mut client, b"QUIT :bye\r\n");
    closed(&mut client);
    server.shutdown().unwrap();
}

#[test]
fn casefold_collision_retry_and_release() {
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut a = connect(server.local_addr());
    let mut b = connect(server.local_addr());
    register(&mut a, "Nick[");
    welcomed(&mut a, "Nick[");
    register(&mut b, "nICK{");
    assert!(line(&mut b).starts_with(":irc.local 433 * nICK{ "));
    send(&mut b, b"NICK Other\r\n");
    welcomed(&mut b, "Other");
    send(&mut a, b"QUIT\r\n");
    closed(&mut a);
    let due = Instant::now() + Duration::from_secs(3);
    let mut c = connect(server.local_addr());
    register(&mut c, "nICK{");
    loop {
        let reply = line(&mut c);
        if reply.starts_with(":irc.local 001 nICK{ ") {
            break;
        }
        assert!(reply.starts_with(":irc.local 433 * nICK{ "));
        assert!(Instant::now() < due);
        thread::sleep(Duration::from_millis(20));
        send(&mut c, b"NICK nICK{\r\n");
    }
    for code in ["002", "003", "004", "005", "422"] {
        assert!(line(&mut c).starts_with(&format!(":irc.local {code} nICK{{ ")));
    }
    server.shutdown().unwrap();
}

#[test]
fn invalid_input_and_credentials_fail_closed() {
    let server = Server::bind(0, Limits::default()).unwrap();
    for bytes in [
        b"PASS secret\r\nNICK Ghost\r\nUSER u 0 * :x\r\n".as_slice(),
        b":forged NICK Ghost\r\n",
        b"NICK Ghost\n",
    ] {
        let mut client = connect(server.local_addr());
        send(&mut client, bytes);
        closed(&mut client);
    }
    let mut invalid = connect(server.local_addr());
    send(&mut invalid, b"NICK 1invalid\r\n");
    assert!(line(&mut invalid).starts_with(":irc.local 432 * "));
    send(&mut invalid, b"USER bad!user 0 * :x\r\n");
    closed(&mut invalid);
    let mut client = connect(server.local_addr());
    register(&mut client, "Ghost");
    welcomed(&mut client, "Ghost");
    server.shutdown().unwrap();
}

#[test]
fn registration_deadline_cannot_be_extended_by_valid_ping() {
    let server = Server::bind(
        0,
        Limits {
            registration_timeout: Duration::from_secs(1),
            ..Limits::default()
        },
    )
    .unwrap();
    let mut client = connect(server.local_addr());
    send(&mut client, b"CAP LS\r\nPING first\r\n");
    assert!(line(&mut client).contains("CAP * LS"));
    assert_eq!(line(&mut client), "PONG irc.local first\r\n");
    thread::sleep(Duration::from_millis(100));
    send(&mut client, b"PING second\r\n");
    assert_eq!(line(&mut client), "PONG irc.local second\r\n");
    closed(&mut client);
    server.shutdown().unwrap();
}

#[test]
fn partial_frame_deadline_cleans_registered_nickname() {
    let server = Server::bind(
        0,
        Limits {
            frame_timeout: Duration::from_secs(1),
            ..Limits::default()
        },
    )
    .unwrap();
    let mut client = connect(server.local_addr());
    register(&mut client, "Retry");
    welcomed(&mut client, "Retry");
    send(&mut client, b"PI");
    thread::sleep(Duration::from_millis(100));
    send(&mut client, b"N");
    closed(&mut client);
    let mut replacement = connect(server.local_addr());
    register(&mut replacement, "Retry");
    welcomed(&mut replacement, "Retry");
    server.shutdown().unwrap();
}

#[test]
fn capacity_rejects_and_recovers_on_disconnect() {
    let server = Server::bind(
        0,
        Limits {
            max_clients: 1,
            ..Limits::default()
        },
    )
    .unwrap();
    let mut first = connect(server.local_addr());
    register(&mut first, "First");
    welcomed(&mut first, "First");
    let mut excess = connect(server.local_addr());
    closed(&mut excess);
    first.get_mut().shutdown(Shutdown::Both).unwrap();
    let due = Instant::now() + Duration::from_secs(3);
    loop {
        let mut replacement = connect(server.local_addr());
        let _ = replacement
            .get_mut()
            .write_all(b"NICK Next\r\nUSER u 0 * :x\r\n");
        let mut reply = String::new();
        if replacement.read_line(&mut reply).is_ok_and(|size| size > 0) {
            assert!(reply.starts_with(":irc.local 001 Next "));
            break;
        }
        assert!(Instant::now() < due);
        thread::sleep(Duration::from_millis(30));
    }
    server.shutdown().unwrap();
}

#[test]
fn shutdown_interrupts_idle_clients_and_rejects_invalid_limits() {
    assert!(
        Server::bind(
            0,
            Limits {
                max_clients: 0,
                ..Limits::default()
            }
        )
        .is_err()
    );
    assert!(
        Server::bind(
            0,
            Limits {
                frame_timeout: Duration::ZERO,
                ..Limits::default()
            }
        )
        .is_err()
    );
    assert!(IngressMetadata::default().verified_peer().is_none());
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut client = connect(server.local_addr());
    send(&mut client, b"PING idle\r\n");
    assert_eq!(line(&mut client), "PONG irc.local idle\r\n");
    server.shutdown().unwrap();
    closed(&mut client);
}

#[test]
fn foreground_cli_serves_loopback_clients() {
    use std::process::{Child, Command, Stdio};

    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_i2pr-ircd"))
            .arg("0")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(child.0.stdout.take().unwrap());
    let mut ready = String::new();
    output.read_line(&mut ready).unwrap();
    let addr: SocketAddr = ready
        .trim()
        .strip_prefix("Listening on ")
        .unwrap()
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    let mut client = connect(addr);
    register(&mut client, "Cli");
    welcomed(&mut client, "Cli");
    send(&mut client, b"QUIT\r\n");
    closed(&mut client);
}

#[test]
fn idle_timeout_releases_registered_nickname() {
    let server = Server::bind(
        0,
        Limits {
            idle_timeout: Duration::from_secs(1),
            ..Limits::default()
        },
    )
    .unwrap();
    let mut client = connect(server.local_addr());
    register(&mut client, "Idle");
    welcomed(&mut client, "Idle");
    closed(&mut client);
    let mut new_client = connect(server.local_addr());
    register(&mut new_client, "Idle");
    welcomed(&mut new_client, "Idle");
    server.shutdown().unwrap();
}

fn joined(client: &mut BufReader<TcpStream>, nick: &str, channel: &str) {
    assert_eq!(
        line(client),
        format!(":{nick}!guest@irc.local JOIN {channel}\r\n")
    );
    assert!(line(client).starts_with(&format!(":irc.local 331 {nick} {channel} ")));
    assert!(line(client).starts_with(&format!(":irc.local 353 {nick} @ {channel} ")));
    assert!(line(client).starts_with(&format!(":irc.local 366 {nick} {channel} ")));
}

#[test]
fn registered_guests_exchange_direct_and_channel_messages_without_cross_channel_leakage() {
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut a = connect(server.local_addr());
    let mut b = connect(server.local_addr());
    let mut c = connect(server.local_addr());
    for (client, name) in [(&mut a, "Alpha"), (&mut b, "Beta"), (&mut c, "Gamma")] {
        register(client, name);
        welcomed(client, name);
    }
    send(&mut a, b"JOIN #Shared\r\n");
    joined(&mut a, "Alpha", "#Shared");
    send(&mut b, b"JOIN #shared\r\n");
    joined(&mut b, "Beta", "#Shared");
    assert_eq!(line(&mut a), ":Beta!guest@irc.local JOIN #Shared\r\n");
    send(&mut c, b"JOIN #Other\r\n");
    joined(&mut c, "Gamma", "#Other");

    send(&mut a, b"PRIVMSG #sHARED :hello channel\r\n");
    assert_eq!(
        line(&mut b),
        ":Alpha!guest@irc.local PRIVMSG #Shared :hello channel\r\n"
    );
    send(&mut a, b"PING noecho\r\n");
    assert_eq!(line(&mut a), "PONG irc.local noecho\r\n");
    send(&mut c, b"PING isolated\r\n");
    assert_eq!(line(&mut c), "PONG irc.local isolated\r\n");

    send(&mut b, b"NOTICE alpha :direct notice\r\n");
    assert_eq!(
        line(&mut a),
        ":Beta!guest@irc.local NOTICE Alpha :direct notice\r\n"
    );
    send(&mut a, b"PRIVMSG beta :direct message\r\n");
    assert_eq!(
        line(&mut b),
        ":Alpha!guest@irc.local PRIVMSG Beta :direct message\r\n"
    );
    send(&mut a, b"NOTICE #Shared :channel notice\r\n");
    assert_eq!(
        line(&mut b),
        ":Alpha!guest@irc.local NOTICE #Shared :channel notice\r\n"
    );

    send(&mut c, b"PRIVMSG #Shared :not a member\r\nPART #Shared\r\nPRIVMSG Missing x\r\nPRIVMSG\r\nPRIVMSG Alpha\r\n");
    for code in ["404", "442", "401", "411", "412"] {
        assert!(line(&mut c).starts_with(&format!(":irc.local {code} Gamma ")));
    }
    send(
        &mut c,
        b"NOTICE Missing :silent\r\nNOTICE #Shared :silent\r\nPING silent\r\n",
    );
    assert_eq!(line(&mut c), "PONG irc.local silent\r\n");
    send(&mut b, b"PING noleak\r\n");
    assert_eq!(line(&mut b), "PONG irc.local noleak\r\n");

    send(&mut b, b"PART #shared :leaving now\r\n");
    assert_eq!(
        line(&mut a),
        ":Beta!guest@irc.local PART #Shared :leaving now\r\n"
    );
    assert_eq!(
        line(&mut b),
        ":Beta!guest@irc.local PART #Shared :leaving now\r\n"
    );
    send(&mut a, b"PRIVMSG #Shared :left member\r\nPING done\r\n");
    assert_eq!(line(&mut a), "PONG irc.local done\r\n");
    send(&mut b, b"PING parted\r\n");
    assert_eq!(line(&mut b), "PONG irc.local parted\r\n");
    send(&mut b, b"JOIN #shared\r\n");
    joined(&mut b, "Beta", "#Shared");
    assert_eq!(line(&mut a), ":Beta!guest@irc.local JOIN #Shared\r\n");
    send(&mut b, b"QUIT :secret reason\r\n");
    assert_eq!(
        line(&mut a),
        ":Beta!guest@irc.local QUIT :Client disconnected\r\n"
    );
    closed(&mut b);
    let mut replacement = connect(server.local_addr());
    register(&mut replacement, "Beta");
    welcomed(&mut replacement, "Beta");
    send(&mut replacement, b"PRIVMSG #Shared :not inherited\r\n");
    assert!(line(&mut replacement).starts_with(":irc.local 404 Beta "));
    server.shutdown().unwrap();
}

#[test]
fn channel_limits_recover_after_part_and_last_member_disconnect() {
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut a = connect(server.local_addr());
    register(&mut a, "Alpha");
    welcomed(&mut a, "Alpha");
    for index in 0..16 {
        let channel = format!("#c{index}");
        send(&mut a, format!("JOIN {channel}\r\n").as_bytes());
        joined(&mut a, "Alpha", &channel);
    }
    send(&mut a, b"JOIN #extra\r\n");
    assert!(line(&mut a).starts_with(":irc.local 405 Alpha #extra "));
    send(&mut a, b"PART #c0\r\nJOIN #extra\r\n");
    assert_eq!(line(&mut a), ":Alpha!guest@irc.local PART #c0\r\n");
    joined(&mut a, "Alpha", "#extra");
    send(&mut a, b"QUIT\r\n");
    closed(&mut a);
    let mut b = connect(server.local_addr());
    register(&mut b, "Alpha");
    welcomed(&mut b, "Alpha");
    send(&mut b, b"PRIVMSG #extra :gone\r\nJOIN #extra\r\n");
    assert!(line(&mut b).starts_with(":irc.local 403 Alpha #extra "));
    joined(&mut b, "Alpha", "#extra");
    server.shutdown().unwrap();
}

#[test]
fn topic_names_and_default_modes_are_member_scoped_and_ephemeral() {
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut a = connect(server.local_addr());
    let mut b = connect(server.local_addr());
    let mut c = connect(server.local_addr());
    for (client, name) in [(&mut a, "Alpha"), (&mut b, "Beta"), (&mut c, "Gamma")] {
        register(client, name);
        welcomed(client, name);
    }
    send(&mut a, b"JOIN #Shared\r\n");
    joined(&mut a, "Alpha", "#Shared");
    send(&mut c, b"JOIN #Other\r\n");
    joined(&mut c, "Gamma", "#Other");

    send(&mut a, b"TOPIC #sHARED\r\n");
    assert_eq!(
        line(&mut a),
        ":irc.local 331 Alpha #Shared :No topic is set\r\n"
    );
    send(&mut a, b"TOPIC #shared :first private topic\r\n");
    assert_eq!(
        line(&mut a),
        ":Alpha!guest@irc.local TOPIC #Shared :first private topic\r\n"
    );
    send(
        &mut c,
        b"TOPIC #shared\r\nTOPIC #shared :intrusion\r\nMODE #shared\r\nNAMES #shared\r\nNAMES\r\n",
    );
    for _ in 0..3 {
        assert_eq!(
            line(&mut c),
            ":irc.local 403 Gamma #shared :No such channel\r\n"
        );
    }
    assert_eq!(
        line(&mut c),
        ":irc.local 366 Gamma #shared :End of NAMES list\r\n"
    );
    assert_eq!(line(&mut c), ":irc.local 353 Gamma @ #Other @Gamma\r\n");
    assert_eq!(
        line(&mut c),
        ":irc.local 366 Gamma * :End of NAMES list\r\n"
    );

    send(&mut b, b"JOIN #shared\r\n");
    assert_eq!(line(&mut b), ":Beta!guest@irc.local JOIN #Shared\r\n");
    assert_eq!(
        line(&mut b),
        ":irc.local 332 Beta #Shared :first private topic\r\n"
    );
    assert_eq!(
        line(&mut b),
        ":irc.local 353 Beta @ #Shared :@Alpha Beta\r\n"
    );
    assert_eq!(
        line(&mut b),
        ":irc.local 366 Beta #Shared :End of NAMES list\r\n"
    );
    assert_eq!(line(&mut a), ":Beta!guest@irc.local JOIN #Shared\r\n");
    send(
        &mut b,
        b"NAMES #shared\r\nMODE #shared\r\nMODE #shared -n\r\nMODE #shared\r\n",
    );
    assert_eq!(
        line(&mut b),
        ":irc.local 353 Beta @ #Shared :@Alpha Beta\r\n"
    );
    assert_eq!(
        line(&mut b),
        ":irc.local 366 Beta #Shared :End of NAMES list\r\n"
    );
    assert_eq!(line(&mut b), ":irc.local 324 Beta #Shared +ns\r\n");
    assert_eq!(
        line(&mut b),
        ":irc.local 482 Beta #Shared :You're not channel operator\r\n"
    );
    assert_eq!(line(&mut b), ":irc.local 324 Beta #Shared +ns\r\n");

    send(&mut b, b"TOPIC #shared :changed by member\r\n");
    for client in [&mut a, &mut b] {
        assert_eq!(
            line(client),
            ":Beta!guest@irc.local TOPIC #Shared :changed by member\r\n"
        );
    }
    let boundary = format!("{} end", "x".repeat(196));
    send(&mut a, format!("TOPIC #shared :{boundary}\r\n").as_bytes());
    for client in [&mut a, &mut b] {
        assert_eq!(
            line(client),
            format!(":Alpha!guest@irc.local TOPIC #Shared :{boundary}\r\n")
        );
    }
    let oversized = format!("TOPIC #shared :{}\r\n", "x".repeat(201));
    send(&mut b, oversized.as_bytes());
    assert_eq!(line(&mut b), ":irc.local 417 Beta :Topic too long\r\n");
    send(&mut a, b"TOPIC #shared\r\n");
    assert_eq!(
        line(&mut a),
        format!(":irc.local 332 Alpha #Shared :{boundary}\r\n")
    );
    send(&mut a, b"TOPIC #shared :\r\n");
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Alpha!guest@irc.local TOPIC #Shared :\r\n");
    }
    send(&mut b, b"TOPIC #shared\r\n");
    assert_eq!(
        line(&mut b),
        ":irc.local 331 Beta #Shared :No topic is set\r\n"
    );
    send(&mut a, b"TOPIC #shared :last topic\r\n");
    for client in [&mut a, &mut b] {
        assert_eq!(
            line(client),
            ":Alpha!guest@irc.local TOPIC #Shared :last topic\r\n"
        );
    }

    send(&mut a, b"PART #Shared\r\n");
    assert_eq!(line(&mut a), ":Alpha!guest@irc.local PART #Shared\r\n");
    assert_eq!(line(&mut b), ":Alpha!guest@irc.local PART #Shared\r\n");
    send(&mut b, b"QUIT\r\n");
    closed(&mut b);
    send(&mut c, b"PING fence\r\n");
    assert_eq!(line(&mut c), "PONG irc.local fence\r\n");
    send(&mut c, b"JOIN #shared\r\n");
    joined(&mut c, "Gamma", "#shared");
    server.shutdown().unwrap();
}

#[test]
fn service_free_listener_has_no_reserved_pseudousers_or_service_capabilities() {
    use i2pr_ircd_server::service_policy::{
        OwnerAvailability, ServiceConfig, ServiceKind, ServiceRegistry,
    };
    let registry =
        ServiceRegistry::resolve(&ServiceConfig::default(), OwnerAvailability::default()).unwrap();
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut guest = connect(server.local_addr());
    send(&mut guest, b"CAP LS 302\r\nCAP REQ :sasl\r\n");
    assert_eq!(line(&mut guest), ":irc.local CAP * LS :\r\n");
    assert_eq!(line(&mut guest), ":irc.local CAP * NAK sasl\r\n");
    send(
        &mut guest,
        b"NICK Guest\r\nUSER user 0 * :guest\r\nCAP END\r\n",
    );
    welcomed(&mut guest, "Guest");
    for kind in ServiceKind::ALL {
        let name = kind.conventional_name();
        assert!(!registry.is_reserved_nick(name));
        send(
            &mut guest,
            format!("PRIVMSG {name} :ordinary text\r\n").as_bytes(),
        );
        assert_eq!(
            line(&mut guest),
            format!(":irc.local 401 Guest {name} :No such nick\r\n")
        );
        let mut ordinary = connect(server.local_addr());
        register(&mut ordinary, name);
        welcomed(&mut ordinary, name);
        send(
            &mut guest,
            format!("PRIVMSG {name} :ordinary text\r\n").as_bytes(),
        );
        assert_eq!(
            line(&mut ordinary),
            format!(":Guest!guest@irc.local PRIVMSG {name} :ordinary text\r\n")
        );
        send(&mut ordinary, b"PRIVMSG Guest :ordinary reply\r\n");
        assert_eq!(
            line(&mut guest),
            format!(":{name}!guest@irc.local PRIVMSG Guest :ordinary reply\r\n")
        );
        send(&mut ordinary, b"QUIT\r\n");
        closed(&mut ordinary);
    }
    send(&mut guest, b"JOIN #chat\r\n");
    assert!(line(&mut guest).contains("JOIN #chat"));
    assert!(line(&mut guest).contains(" 331 Guest #chat "));
    assert!(line(&mut guest).contains(" 353 Guest @ #chat "));
    assert!(line(&mut guest).contains(" 366 Guest #chat "));
    send(&mut guest, b"PING :after\r\n");
    assert_eq!(line(&mut guest), "PONG irc.local after\r\n");
    server.shutdown().unwrap();
}

#[test]
fn nickname_change_rekeys_membership_and_deduplicates_shared_peers() {
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut a = connect(server.local_addr());
    let mut b = connect(server.local_addr());
    let mut c = connect(server.local_addr());
    for (client, name) in [(&mut a, "Alpha"), (&mut b, "Beta["), (&mut c, "Other")] {
        register(client, name);
        welcomed(client, name);
    }
    for channel in ["#one", "#two"] {
        let join = format!("JOIN {channel}\r\n");
        send(&mut a, join.as_bytes());
        joined(&mut a, "Alpha", channel);
        send(&mut b, join.as_bytes());
        joined(&mut b, "Beta[", channel);
        assert_eq!(
            line(&mut a),
            format!(":Beta[!guest@irc.local JOIN {channel}\r\n")
        );
    }
    send(
        &mut a,
        b"NICK beta{\r\nNICK 1bad\r\nNICK\r\nNICK Renamed\r\nUSER u 0 * :x\r\n",
    );
    assert_eq!(
        line(&mut a),
        ":irc.local 433 Alpha beta{ :Nickname is already in use\r\n"
    );
    assert_eq!(
        line(&mut a),
        ":irc.local 432 Alpha 1bad :Erroneous nickname\r\n"
    );
    assert_eq!(line(&mut a), ":irc.local 431 Alpha :No nickname given\r\n");
    assert_eq!(line(&mut a), ":Alpha!guest@irc.local NICK Renamed\r\n");
    assert_eq!(
        line(&mut a),
        ":irc.local 462 Renamed :Already registered\r\n"
    );
    assert_eq!(line(&mut b), ":Alpha!guest@irc.local NICK Renamed\r\n");
    send(&mut b, b"PING once\r\n");
    assert_eq!(line(&mut b), "PONG irc.local once\r\n");
    send(&mut c, b"PING unrelated\r\n");
    assert_eq!(line(&mut c), "PONG irc.local unrelated\r\n");
    send(&mut a, b"NICK rENAMED\r\nNICK rENAMED\r\nPING same\r\n");
    assert_eq!(line(&mut a), ":Renamed!guest@irc.local NICK rENAMED\r\n");
    assert_eq!(line(&mut a), "PONG irc.local same\r\n");
    assert_eq!(line(&mut b), ":Renamed!guest@irc.local NICK rENAMED\r\n");
    send(&mut b, b"PRIVMSG renamed :direct\r\n");
    assert_eq!(
        line(&mut a),
        ":Beta[!guest@irc.local PRIVMSG rENAMED direct\r\n"
    );
    send(&mut a, b"PRIVMSG #two :message\r\n");
    assert_eq!(
        line(&mut b),
        ":rENAMED!guest@irc.local PRIVMSG #two message\r\n"
    );
    send(&mut b, b"PRIVMSG Alpha :old\r\n");
    assert_eq!(line(&mut b), ":irc.local 401 Beta[ Alpha :No such nick\r\n");
    let mut replacement = connect(server.local_addr());
    register(&mut replacement, "Alpha");
    welcomed(&mut replacement, "Alpha");
    send(&mut a, b"QUIT\r\n");
    closed(&mut a);
    assert_eq!(
        line(&mut b),
        ":rENAMED!guest@irc.local QUIT :Client disconnected\r\n"
    );
    send(&mut b, b"NAMES #one\r\n");
    assert_eq!(line(&mut b), ":irc.local 353 Beta[ @ #one Beta[\r\n");
    assert!(line(&mut b).starts_with(":irc.local 366 Beta[ #one "));
    server.shutdown().unwrap();
}

#[test]
fn whois_and_away_expose_only_fixed_profile_and_shared_channels() {
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut a = connect(server.local_addr());
    let mut b = connect(server.local_addr());
    let mut c = connect(server.local_addr());
    for (client, name) in [(&mut a, "Alpha"), (&mut b, "Beta"), (&mut c, "Other")] {
        register(client, name);
        welcomed(client, name);
    }
    send(&mut a, b"JOIN #shared\r\nJOIN #private\r\n");
    joined(&mut a, "Alpha", "#shared");
    joined(&mut a, "Alpha", "#private");
    send(&mut b, b"JOIN #shared\r\n");
    joined(&mut b, "Beta", "#shared");
    assert!(line(&mut a).contains("JOIN #shared"));
    send(&mut a, b"AWAY :Back later\r\n");
    assert_eq!(
        line(&mut a),
        ":irc.local 306 Alpha :You have been marked as being away\r\n"
    );
    send(&mut b, b"WHOIS aLPHA\r\n");
    assert_eq!(
        line(&mut b),
        ":irc.local 311 Beta Alpha guest irc.local * :IRC user\r\n"
    );
    assert_eq!(
        line(&mut b),
        ":irc.local 312 Beta Alpha irc.local :IRC server\r\n"
    );
    assert_eq!(line(&mut b), ":irc.local 319 Beta Alpha @#shared\r\n");
    assert_eq!(line(&mut b), ":irc.local 301 Beta Alpha :Back later\r\n");
    assert_eq!(
        line(&mut b),
        ":irc.local 318 Beta Alpha :End of WHOIS list\r\n"
    );
    send(&mut c, b"WHOIS Alpha\r\n");
    for code in ["311", "312", "301", "318"] {
        let reply = line(&mut c);
        assert!(reply.starts_with(&format!(":irc.local {code} Other Alpha ")));
        for private in [
            "#private",
            "#shared",
            "secret-user",
            "secret-realname",
            "127.0.0.1",
        ] {
            assert!(!reply.contains(private));
        }
    }
    send(&mut b, b"PRIVMSG Alpha hi\r\n");
    assert_eq!(line(&mut a), ":Beta!guest@irc.local PRIVMSG Alpha hi\r\n");
    assert_eq!(line(&mut b), ":irc.local 301 Beta Alpha :Back later\r\n");
    send(
        &mut b,
        b"NOTICE Alpha hi\r\nPRIVMSG #shared hi\r\nPING silent\r\n",
    );
    assert!(line(&mut a).contains("NOTICE Alpha hi"));
    assert!(line(&mut a).contains("PRIVMSG #shared hi"));
    assert_eq!(line(&mut b), "PONG irc.local silent\r\n");
    send(&mut a, format!("AWAY :{}\r\n", "x".repeat(201)).as_bytes());
    assert_eq!(
        line(&mut a),
        ":irc.local 417 Alpha :Away message too long\r\n"
    );
    send(&mut b, b"PRIVMSG Alpha hi\r\n");
    assert!(line(&mut a).contains("PRIVMSG Alpha hi"));
    assert!(line(&mut b).contains("301 Beta Alpha :Back later"));
    send(&mut a, b"NICK Next\r\n");
    assert_eq!(line(&mut a), ":Alpha!guest@irc.local NICK Next\r\n");
    assert_eq!(line(&mut b), ":Alpha!guest@irc.local NICK Next\r\n");
    send(&mut b, b"WHOIS Next\r\n");
    for code in ["311", "312", "319", "301", "318"] {
        let reply = line(&mut b);
        assert!(reply.starts_with(&format!(":irc.local {code} Beta Next ")));
        if code == "301" {
            assert!(reply.ends_with(":Back later\r\n"));
        }
    }
    send(&mut a, b"AWAY :\r\n");
    assert_eq!(
        line(&mut a),
        ":irc.local 305 Next :You are no longer marked as being away\r\n"
    );
    send(&mut b, b"WHOIS Next\r\n");
    for code in ["311", "312", "319", "318"] {
        assert!(line(&mut b).starts_with(&format!(":irc.local {code} Beta Next ")));
    }
    send(&mut b, b"WHOIS Alpha\r\nWHOIS *\r\n");
    for nick in ["Alpha", "*"] {
        assert!(line(&mut b).starts_with(&format!(":irc.local 401 Beta {nick} ")));
        assert!(line(&mut b).starts_with(&format!(":irc.local 318 Beta {nick} ")));
    }
    server.shutdown().unwrap();
}

#[test]
fn competing_nickname_changes_admit_exactly_one_folded_owner() {
    use std::sync::{Arc, Barrier};
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut a = connect(server.local_addr());
    let mut b = connect(server.local_addr());
    register(&mut a, "Alpha");
    welcomed(&mut a, "Alpha");
    register(&mut b, "Beta");
    welcomed(&mut b, "Beta");
    let gate = Arc::new(Barrier::new(3));
    let attempt = |mut client, gate: Arc<Barrier>, target: &'static [u8]| {
        thread::spawn(move || {
            gate.wait();
            send(&mut client, target);
            let reply = line(&mut client);
            (client, reply)
        })
    };
    let a = attempt(a, gate.clone(), b"NICK Race[\r\n");
    let b = attempt(b, gate.clone(), b"NICK rACE{\r\n");
    gate.wait();
    let (mut a, result_a) = a.join().unwrap();
    let (mut b, result_b) = b.join().unwrap();
    let (winner, loser, expected) = match (result_a.contains(" NICK "), result_b.contains(" NICK "))
    {
        (true, false) => {
            assert_eq!(result_a, ":Alpha!guest@irc.local NICK Race[\r\n");
            assert_eq!(
                result_b,
                ":irc.local 433 Beta rACE{ :Nickname is already in use\r\n"
            );
            (&mut a, &mut b, ":Beta!guest@irc.local PRIVMSG Race[ hi\r\n")
        }
        (false, true) => {
            assert_eq!(
                result_a,
                ":irc.local 433 Alpha Race[ :Nickname is already in use\r\n"
            );
            assert_eq!(result_b, ":Beta!guest@irc.local NICK rACE{\r\n");
            (
                &mut b,
                &mut a,
                ":Alpha!guest@irc.local PRIVMSG rACE{ hi\r\n",
            )
        }
        _ => panic!("exactly one owner required"),
    };
    send(loser, b"PRIVMSG race{ hi\r\n");
    assert_eq!(line(winner), expected);
    server.shutdown().unwrap();
}

#[test]
fn channel_operator_permissions_follow_membership_and_nickname() {
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut a = connect(server.local_addr());
    let mut b = connect(server.local_addr());
    let mut c = connect(server.local_addr());
    for (client, name) in [(&mut a, "Alpha"), (&mut b, "Beta"), (&mut c, "Gamma")] {
        register(client, name);
        welcomed(client, name);
    }
    send(&mut a, b"JOIN #Ops\r\n");
    assert_eq!(line(&mut a), ":Alpha!guest@irc.local JOIN #Ops\r\n");
    assert!(line(&mut a).contains(" 331 Alpha #Ops "));
    assert_eq!(line(&mut a), ":irc.local 353 Alpha @ #Ops @Alpha\r\n");
    assert!(line(&mut a).contains(" 366 Alpha #Ops "));
    send(&mut b, b"JOIN #ops\r\n");
    joined(&mut b, "Beta", "#Ops");
    assert_eq!(line(&mut a), ":Beta!guest@irc.local JOIN #Ops\r\n");
    send(&mut c, b"KICK #ops Alpha\r\nMODE #ops +o Gamma\r\n");
    for _ in 0..2 {
        assert_eq!(
            line(&mut c),
            ":irc.local 403 Gamma #ops :No such channel\r\n"
        );
    }
    send(&mut b, b"MODE #ops +o Beta\r\nKICK #ops Alpha\r\n");
    for _ in 0..2 {
        assert_eq!(
            line(&mut b),
            ":irc.local 482 Beta #Ops :You're not channel operator\r\n"
        );
    }
    send(
        &mut a,
        b"MODE #ops +ot Beta\r\nMODE #ops -s\r\nMODE #ops +o Gamma\r\nMODE #ops +t\r\n",
    );
    assert!(line(&mut a).contains(" 461 Alpha MODE "));
    assert!(line(&mut a).contains(" 472 Alpha s "));
    assert!(line(&mut a).contains(" 441 Alpha Gamma #Ops "));
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Alpha!guest@irc.local MODE #Ops +t\r\n");
    }
    send(&mut b, b"MODE #ops\r\nTOPIC #ops :blocked\r\n");
    assert_eq!(line(&mut b), ":irc.local 324 Beta #Ops +nst\r\n");
    assert_eq!(
        line(&mut b),
        ":irc.local 482 Beta #Ops :You're not channel operator\r\n"
    );
    send(&mut a, b"MODE #ops +o bETA\r\nMODE #ops -o Beta\r\n");
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Alpha!guest@irc.local MODE #Ops +o Beta\r\n");
        assert_eq!(line(client), ":Alpha!guest@irc.local MODE #Ops -o Beta\r\n");
    }
    send(&mut b, b"KICK #ops Alpha\r\n");
    assert!(line(&mut b).contains(" 482 Beta #Ops "));
    send(&mut a, b"MODE #ops +o Beta\r\n");
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Alpha!guest@irc.local MODE #Ops +o Beta\r\n");
    }
    send(&mut b, b"NICK Renamed[\r\n");
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Beta!guest@irc.local NICK Renamed[\r\n");
    }
    send(&mut b, b"KICK #ops Alpha,Gamma\r\n");
    assert!(line(&mut b).contains(" 461 Renamed[ KICK "));
    send(
        &mut b,
        format!("KICK #ops Alpha :{}\r\n", "x".repeat(480)).as_bytes(),
    );
    assert!(line(&mut b).contains(" 417 Renamed[ "));
    send(&mut b, b"NAMES #ops\r\nKICK #ops Alpha :test removal\r\n");
    assert_eq!(
        line(&mut b),
        ":irc.local 353 Renamed[ @ #Ops :@Alpha @Renamed[\r\n"
    );
    assert!(line(&mut b).contains(" 366 Renamed[ #Ops "));
    for client in [&mut a, &mut b] {
        assert_eq!(
            line(client),
            ":Renamed[!guest@irc.local KICK #Ops Alpha :test removal\r\n"
        );
    }
    send(&mut a, b"PRIVMSG #ops :blocked\r\nJOIN #ops\r\n");
    assert!(line(&mut a).contains(" 404 Alpha #ops "));
    assert_eq!(line(&mut a), ":Alpha!guest@irc.local JOIN #Ops\r\n");
    assert!(line(&mut a).contains(" 331 Alpha #Ops "));
    assert_eq!(
        line(&mut a),
        ":irc.local 353 Alpha @ #Ops :Alpha @Renamed[\r\n"
    );
    assert!(line(&mut a).contains(" 366 Alpha #Ops "));
    assert_eq!(line(&mut b), ":Alpha!guest@irc.local JOIN #Ops\r\n");
    send(&mut a, b"KICK #ops Renamed{\r\n");
    assert!(line(&mut a).contains(" 482 Alpha #Ops "));
    send(&mut b, b"MODE #ops -t\r\nPART #ops\r\n");
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Renamed[!guest@irc.local MODE #Ops -t\r\n");
        assert_eq!(line(client), ":Renamed[!guest@irc.local PART #Ops\r\n");
    }
    send(
        &mut a,
        b"TOPIC #ops :still a member\r\nMODE #ops +o Alpha\r\nPART #ops\r\n",
    );
    assert_eq!(
        line(&mut a),
        ":Alpha!guest@irc.local TOPIC #Ops :still a member\r\n"
    );
    assert!(line(&mut a).contains(" 482 Alpha #Ops "));
    assert_eq!(line(&mut a), ":Alpha!guest@irc.local PART #Ops\r\n");
    send(&mut c, b"PING untouched\r\nJOIN #ops\r\n");
    assert_eq!(line(&mut c), "PONG irc.local untouched\r\n");
    assert_eq!(line(&mut c), ":Gamma!guest@irc.local JOIN #ops\r\n");
    assert!(line(&mut c).contains(" 331 Gamma #ops "));
    assert_eq!(line(&mut c), ":irc.local 353 Gamma @ #ops @Gamma\r\n");
    assert!(line(&mut c).contains(" 366 Gamma #ops "));
    server.shutdown().unwrap();
}

#[test]
fn invitation_grants_follow_live_guest_not_reusable_nickname_or_channel() {
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut a = connect(server.local_addr());
    let mut b = connect(server.local_addr());
    let mut c = connect(server.local_addr());
    for (client, name) in [(&mut a, "Alpha"), (&mut b, "Beta"), (&mut c, "Gamma[")] {
        register(client, name);
        welcomed(client, name);
    }
    send(&mut a, b"JOIN #Ops\r\n");
    joined(&mut a, "Alpha", "#Ops");
    send(&mut b, b"JOIN #ops\r\n");
    joined(&mut b, "Beta", "#Ops");
    assert_eq!(line(&mut a), ":Beta!guest@irc.local JOIN #Ops\r\n");
    send(&mut a, b"MODE #ops +it\r\nMODE #ops +i\r\n");
    assert!(line(&mut a).contains(" 461 Alpha MODE "));
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Alpha!guest@irc.local MODE #Ops +i\r\n");
    }
    send(&mut b, b"MODE #ops\r\nINVITE Gamma{ #ops\r\n");
    assert_eq!(line(&mut b), ":irc.local 324 Beta #Ops +nsi\r\n");
    assert!(line(&mut b).contains(" 482 Beta #Ops "));
    send(&mut c, b"JOIN #ops\r\nMODE #ops\r\nINVITE Alpha #ops\r\n");
    assert!(line(&mut c).contains(" 473 Gamma[ #ops "));
    assert!(line(&mut c).contains(" 403 Gamma[ #ops "));
    assert!(line(&mut c).contains(" 403 Gamma[ #ops "));
    send(&mut a, b"INVITE Gamma{,Beta #ops\r\nINVITE Gamma{ #ops,#other\r\nINVITE Beta #ops\r\nINVITE Missing #ops\r\nINVITE Gamma{ #ops\r\nINVITE Gamma{ #ops\r\n");
    assert!(line(&mut a).contains(" 461 Alpha INVITE "));
    assert!(line(&mut a).contains(" 403 Alpha #ops,#other "));
    assert!(line(&mut a).contains(" 443 Alpha Beta #Ops "));
    assert!(line(&mut a).contains(" 401 Alpha Missing "));
    for _ in 0..2 {
        assert_eq!(line(&mut a), ":irc.local 341 Alpha Gamma[ #Ops\r\n");
        assert_eq!(
            line(&mut c),
            ":Alpha!guest@irc.local INVITE Gamma[ #Ops\r\n"
        );
    }
    send(&mut b, b"PING no-notify\r\n");
    assert_eq!(line(&mut b), "PONG irc.local no-notify\r\n");
    send(&mut c, b"NICK Guest\r\n");
    assert_eq!(line(&mut c), ":Gamma[!guest@irc.local NICK Guest\r\n");
    let mut d = connect(server.local_addr());
    register(&mut d, "Gamma{");
    welcomed(&mut d, "Gamma{");
    send(&mut d, b"JOIN #ops\r\n");
    assert!(line(&mut d).contains(" 473 Gamma{ #ops "));
    send(&mut c, b"JOIN #ops\r\n");
    assert_eq!(line(&mut c), ":Guest!guest@irc.local JOIN #Ops\r\n");
    assert!(line(&mut c).contains(" 331 Guest #Ops "));
    assert_eq!(
        line(&mut c),
        ":irc.local 353 Guest @ #Ops :@Alpha Beta Guest\r\n"
    );
    assert!(line(&mut c).contains(" 366 Guest #Ops "));
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Guest!guest@irc.local JOIN #Ops\r\n");
    }
    send(&mut c, b"PART #ops\r\nJOIN #ops\r\n");
    for client in [&mut a, &mut b, &mut c] {
        assert_eq!(line(client), ":Guest!guest@irc.local PART #Ops\r\n");
    }
    assert!(line(&mut c).contains(" 473 Guest #ops "));
    send(&mut a, b"INVITE Guest #ops\r\n");
    assert_eq!(line(&mut a), ":irc.local 341 Alpha Guest #Ops\r\n");
    assert_eq!(line(&mut c), ":Alpha!guest@irc.local INVITE Guest #Ops\r\n");
    send(&mut c, b"QUIT\r\n");
    closed(&mut c);
    let mut c = connect(server.local_addr());
    register(&mut c, "Guest");
    welcomed(&mut c, "Guest");
    send(&mut c, b"JOIN #ops\r\n");
    assert!(line(&mut c).contains(" 473 Guest #ops "));
    send(
        &mut a,
        b"INVITE Gamma{ #ops\r\nMODE #ops -i\r\nMODE #ops +i\r\n",
    );
    assert_eq!(line(&mut a), ":irc.local 341 Alpha Gamma{ #Ops\r\n");
    assert_eq!(
        line(&mut d),
        ":Alpha!guest@irc.local INVITE Gamma{ #Ops\r\n"
    );
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Alpha!guest@irc.local MODE #Ops -i\r\n");
        assert_eq!(line(client), ":Alpha!guest@irc.local MODE #Ops +i\r\n");
    }
    send(&mut d, b"JOIN #ops\r\n");
    assert!(line(&mut d).contains(" 473 Gamma{ #ops "));
    send(&mut a, b"INVITE Gamma{ #ops\r\nPART #ops\r\n");
    assert_eq!(line(&mut a), ":irc.local 341 Alpha Gamma{ #Ops\r\n");
    assert_eq!(
        line(&mut d),
        ":Alpha!guest@irc.local INVITE Gamma{ #Ops\r\n"
    );
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Alpha!guest@irc.local PART #Ops\r\n");
    }
    send(&mut b, b"PART #ops\r\n");
    assert_eq!(line(&mut b), ":Beta!guest@irc.local PART #Ops\r\n");
    send(&mut a, b"JOIN #ops\r\nMODE #ops +i\r\n");
    joined(&mut a, "Alpha", "#ops");
    assert_eq!(line(&mut a), ":Alpha!guest@irc.local MODE #ops +i\r\n");
    send(&mut d, b"JOIN #ops\r\n");
    assert!(line(&mut d).contains(" 473 Gamma{ #ops "));
    server.shutdown().unwrap();
}

#[test]
fn moderated_channels_grant_speech_without_operator_privileges() {
    let server = Server::bind(0, Limits::default()).unwrap();
    let mut a = connect(server.local_addr());
    let mut b = connect(server.local_addr());
    let mut c = connect(server.local_addr());
    for (client, name) in [(&mut a, "Alpha"), (&mut b, "Beta["), (&mut c, "Gamma")] {
        register(client, name);
        welcomed(client, name);
    }
    send(&mut a, b"JOIN #Voice\r\n");
    joined(&mut a, "Alpha", "#Voice");
    send(&mut b, b"JOIN #voice\r\n");
    joined(&mut b, "Beta[", "#Voice");
    assert_eq!(line(&mut a), ":Beta[!guest@irc.local JOIN #Voice\r\n");
    send(&mut a, b"MODE #voice +mv Beta{\r\nMODE #voice +m\r\n");
    assert!(line(&mut a).contains(" 461 Alpha MODE "));
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Alpha!guest@irc.local MODE #Voice +m\r\n");
    }
    send(&mut b, b"MODE #voice\r\nMODE #voice +v Beta{\r\nPRIVMSG #voice :blocked\r\nNOTICE #voice :quiet\r\nPING barrier\r\n");
    assert_eq!(line(&mut b), ":irc.local 324 Beta[ #Voice +nsm\r\n");
    assert!(line(&mut b).contains(" 482 Beta[ #Voice "));
    assert!(line(&mut b).contains(" 404 Beta[ #voice "));
    assert_eq!(line(&mut b), "PONG irc.local barrier\r\n");
    send(&mut a, b"PING no-leak\r\nMODE #voice +v Beta{,Gamma\r\nMODE #voice +v Gamma\r\nMODE #voice +v bETA{\r\n");
    assert_eq!(line(&mut a), "PONG irc.local no-leak\r\n");
    assert!(line(&mut a).contains(" 461 Alpha MODE "));
    assert!(line(&mut a).contains(" 441 Alpha Gamma #Voice "));
    for client in [&mut a, &mut b] {
        assert_eq!(
            line(client),
            ":Alpha!guest@irc.local MODE #Voice +v Beta[\r\n"
        );
    }
    send(&mut a, b"NAMES #voice\r\nWHOIS Beta{\r\n");
    assert_eq!(
        line(&mut a),
        ":irc.local 353 Alpha @ #Voice :@Alpha +Beta[\r\n"
    );
    assert!(line(&mut a).contains(" 366 Alpha #Voice "));
    assert!(line(&mut a).contains(" 311 Alpha Beta[ "));
    assert!(line(&mut a).contains(" 312 Alpha Beta[ "));
    assert_eq!(line(&mut a), ":irc.local 319 Alpha Beta[ +#Voice\r\n");
    assert!(line(&mut a).contains(" 318 Alpha Beta[ "));
    send(&mut c, b"WHOIS Beta{\r\nPRIVMSG #voice :outsider\r\n");
    assert!(line(&mut c).contains(" 311 Gamma Beta[ "));
    assert!(line(&mut c).contains(" 312 Gamma Beta[ "));
    assert!(line(&mut c).contains(" 318 Gamma Beta[ "));
    assert!(line(&mut c).contains(" 404 Gamma #voice "));
    send(&mut b, b"PRIVMSG #voice :voiced\r\nNOTICE #voice :also voiced\r\nKICK #voice Alpha\r\nNICK Renamed\r\n");
    assert!(line(&mut b).contains(" 482 Beta[ #Voice "));
    assert_eq!(
        line(&mut a),
        ":Beta[!guest@irc.local PRIVMSG #Voice voiced\r\n"
    );
    assert_eq!(
        line(&mut a),
        ":Beta[!guest@irc.local NOTICE #Voice :also voiced\r\n"
    );
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Beta[!guest@irc.local NICK Renamed\r\n");
    }
    send(
        &mut a,
        b"MODE #voice +o Renamed\r\nNAMES #voice\r\nMODE #voice -o Renamed\r\nNAMES #voice\r\n",
    );
    assert_eq!(
        line(&mut a),
        ":Alpha!guest@irc.local MODE #Voice +o Renamed\r\n"
    );
    assert_eq!(
        line(&mut a),
        ":irc.local 353 Alpha @ #Voice :@Alpha @Renamed\r\n"
    );
    assert!(line(&mut a).contains(" 366 Alpha #Voice "));
    assert_eq!(
        line(&mut a),
        ":Alpha!guest@irc.local MODE #Voice -o Renamed\r\n"
    );
    assert_eq!(
        line(&mut a),
        ":irc.local 353 Alpha @ #Voice :@Alpha +Renamed\r\n"
    );
    assert!(line(&mut a).contains(" 366 Alpha #Voice "));
    assert_eq!(
        line(&mut b),
        ":Alpha!guest@irc.local MODE #Voice +o Renamed\r\n"
    );
    assert_eq!(
        line(&mut b),
        ":Alpha!guest@irc.local MODE #Voice -o Renamed\r\n"
    );
    send(&mut b, b"PRIVMSG #voice :after rename\r\n");
    assert_eq!(
        line(&mut a),
        ":Renamed!guest@irc.local PRIVMSG #Voice :after rename\r\n"
    );
    send(&mut a, b"MODE #voice -v Renamed\r\n");
    for client in [&mut a, &mut b] {
        assert_eq!(
            line(client),
            ":Alpha!guest@irc.local MODE #Voice -v Renamed\r\n"
        );
    }
    send(&mut b, b"PRIVMSG #voice :now denied\r\n");
    assert!(line(&mut b).contains(" 404 Renamed #voice "));
    send(&mut a, b"MODE #voice +v Renamed\r\nKICK #voice Renamed\r\n");
    for client in [&mut a, &mut b] {
        assert_eq!(
            line(client),
            ":Alpha!guest@irc.local MODE #Voice +v Renamed\r\n"
        );
        assert_eq!(
            line(client),
            ":Alpha!guest@irc.local KICK #Voice Renamed Alpha\r\n"
        );
    }
    send(
        &mut b,
        b"JOIN #voice\r\nPRIVMSG #voice :no inherited voice\r\n",
    );
    joined(&mut b, "Renamed", "#Voice");
    assert_eq!(line(&mut a), ":Renamed!guest@irc.local JOIN #Voice\r\n");
    assert!(line(&mut b).contains(" 404 Renamed #voice "));
    send(&mut a, b"MODE #voice -m\r\n");
    for client in [&mut a, &mut b] {
        assert_eq!(line(client), ":Alpha!guest@irc.local MODE #Voice -m\r\n");
    }
    send(&mut b, b"PRIVMSG #voice :open again\r\n");
    assert_eq!(
        line(&mut a),
        ":Renamed!guest@irc.local PRIVMSG #Voice :open again\r\n"
    );
    server.shutdown().unwrap();
}
