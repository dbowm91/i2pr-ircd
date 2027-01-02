use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::sync_channel,
    },
    thread,
    time::{Duration, Instant},
};

use base64ct::{Base64, Encoding};
use ircd_network::{
    client_admission::{Limits, Rate, Refusal},
    i2p::StreamError,
    sam_ingress::{IngressError, StockSamIngress},
};

const WAIT: Duration = Duration::from_secs(3);
const PRIVATE_LABEL: &str = "a3db5skljcfejdbjyhwa3uq4v2tugpmeu24uvftv2kfd6wxgyxdq.b32.i2p";

fn destination(byte: u8) -> String {
    let mut raw = vec![byte; 384];
    raw.extend([0, 0, 0]);
    Base64::encode_string(&raw)
        .replace('+', "-")
        .replace('/', "~")
}

fn expect(socket: &mut BufReader<TcpStream>, expected: &str) {
    let mut line = String::new();
    socket.read_line(&mut line).unwrap();
    assert_eq!(line, expected);
}

fn hello(listener: &TcpListener) -> BufReader<TcpStream> {
    let socket = listener.accept().unwrap().0;
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.set_write_timeout(Some(WAIT)).unwrap();
    let mut socket = BufReader::new(socket);
    expect(&mut socket, "HELLO VERSION MIN=3.1 MAX=3.3\n");
    socket
        .get_mut()
        .write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n")
        .unwrap();
    socket
}

fn owner(listener: &TcpListener) -> BufReader<TcpStream> {
    let mut socket = hello(listener);
    expect(
        &mut socket,
        "SESSION CREATE STYLE=STREAM ID=irc DESTINATION=TRANSIENT SIGNATURE_TYPE=7\n",
    );
    socket
        .get_mut()
        .write_all(b"SESSION STATUS RESULT=OK DESTINATION=synthetic-owner-not-a-key\n")
        .unwrap();
    socket
}

fn accept(listener: &TcpListener) -> BufReader<TcpStream> {
    let mut socket = hello(listener);
    expect(&mut socket, "STREAM ACCEPT ID=irc SILENT=false\n");
    socket
}

fn reply(socket: &mut BufReader<TcpStream>, destination: &str, port: u16, payload: &str) {
    socket
        .get_mut()
        .write_all(
            format!(
                "STREAM STATUS RESULT=OK\n{destination} FROM_PORT={port} TO_PORT=6667\n{payload}"
            )
            .as_bytes(),
        )
        .unwrap();
}

#[test]
fn actual_stock_sam_binding_limits_and_owner_close() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mock = thread::spawn(move || {
        let mut control = owner(&listener);
        let mut first = accept(&listener);
        reply(&mut first, &destination(1), 100, "PING :first\r\n");
        expect(&mut first, "PONG :first\r\n");
        let mut duplicate = accept(&listener);
        reply(&mut duplicate, &destination(1), 101, "");
        assert_eq!(duplicate.read(&mut [0]).unwrap(), 0);
        let mut invalid = accept(&listener);
        reply(&mut invalid, PRIVATE_LABEL, 100, "");
        assert_eq!(invalid.read(&mut [0]).unwrap(), 0);
        let mut second = accept(&listener);
        reply(&mut second, &destination(2), 100, "PING :second\r\n");
        expect(&mut second, "PONG :second\r\n");
        assert_eq!(first.read(&mut [0]).unwrap(), 0);
        let mut reuse = accept(&listener);
        reply(&mut reuse, &destination(1), 102, "PING :reuse\r\n");
        assert_eq!(control.read(&mut [0]).unwrap(), 0);
        assert_eq!(reuse.read(&mut [0]).unwrap(), 0);
        assert_eq!(second.read(&mut [0]).unwrap(), 0);
    });
    let mut ingress = StockSamIngress::open(
        endpoint,
        "irc",
        Limits {
            destination_live: 1,
            destination_command_rate: Rate {
                count: 1,
                seconds: 3600,
            },
            ..Limits::default()
        },
        Arc::new(AtomicBool::new(false)),
        WAIT,
    )
    .unwrap();
    let mut first = ingress.accept(WAIT).unwrap();
    let label = ingress.operator_destination(&first).unwrap();
    assert_eq!(label.as_b32(), PRIVATE_LABEL);
    assert!(!format!("{label:?}").contains(PRIVATE_LABEL));
    let mut payload = [0; 13];
    first.read_exact(&mut payload).unwrap();
    assert_eq!(&payload, b"PING :first\r\n");
    first.authorize_command().unwrap();
    first.write_all(b"PONG :first\r\n").unwrap();
    assert_eq!(
        ingress.accept(WAIT).err(),
        Some(IngressError::Admission(Refusal::DestinationLive))
    );
    assert_eq!(
        ingress.accept(WAIT).err(),
        Some(IngressError::Admission(Refusal::Stream(
            StreamError::InvalidDestination
        )))
    );
    let mut second = ingress.accept(WAIT).unwrap();
    assert_ne!(ingress.operator_destination(&second).unwrap(), label);
    let mut payload = [0; 14];
    second.read_exact(&mut payload).unwrap();
    assert_eq!(&payload, b"PING :second\r\n");
    second.authorize_command().unwrap();
    second.write_all(b"PONG :second\r\n").unwrap();
    drop(first);
    let mut reuse = ingress.accept(WAIT).unwrap();
    assert_eq!(ingress.operator_destination(&reuse).unwrap(), label);
    assert_eq!(
        reuse.authorize_command(),
        Err(Refusal::DestinationCommandRate)
    );
    let mut payload = [0; 13];
    reuse.read_exact(&mut payload).unwrap();
    assert_eq!(&payload, b"PING :reuse\r\n");
    drop(ingress);
    assert_eq!(reuse.authorize_command(), Err(Refusal::Revoked));
    assert!(reuse.write_all(b"denied").is_err());
    assert!(second.read(&mut [0]).is_err());
    drop(reuse);
    drop(second);
    mock.join().unwrap();
}

#[test]
fn pending_accept_deadline_and_cancellation_close_real_sockets() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let (ready, wait) = sync_channel(1);
    let mock = thread::spawn(move || {
        let mut control = owner(&listener);
        let mut stalled = accept(&listener);
        stalled
            .get_mut()
            .write_all(b"STREAM STATUS RESULT=OK\n")
            .unwrap();
        assert_eq!(stalled.read(&mut [0]).unwrap(), 0);
        let mut canceled = accept(&listener);
        canceled
            .get_mut()
            .write_all(b"STREAM STATUS RESULT=OK\n")
            .unwrap();
        ready.send(()).unwrap();
        assert_eq!(canceled.read(&mut [0]).unwrap(), 0);
        assert_eq!(control.read(&mut [0]).unwrap(), 0);
    });
    let stop = Arc::new(AtomicBool::new(false));
    let mut ingress =
        StockSamIngress::open(endpoint, "irc", Limits::default(), stop.clone(), WAIT).unwrap();
    let start = Instant::now();
    assert_eq!(
        ingress.accept(Duration::from_millis(200)).err(),
        Some(IngressError::Deadline)
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    let worker = thread::spawn(move || {
        let result = ingress.accept(WAIT).err();
        assert_eq!(result, Some(IngressError::Closed));
        drop(ingress);
    });
    wait.recv_timeout(WAIT).unwrap();
    let start = Instant::now();
    stop.store(true, Ordering::Release);
    worker.join().unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
    mock.join().unwrap();
}
