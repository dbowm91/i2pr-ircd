#![forbid(unsafe_code)]

use i2pr_ircd_server::{Limits, Server};
use std::io::{self, Write};
use std::time::Duration;

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let port = match args.next().as_deref() {
        None => 6667,
        Some("--help") => {
            println!("Usage: i2pr-ircd [port] (IPv4 loopback only)");
            return Ok(());
        }
        Some(port) => port
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?,
    };
    if args.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected argument",
        ));
    }
    let server = Server::bind(port, Limits::default())?;
    println!("Listening on {}", server.local_addr());
    io::stdout().flush()?;
    while !server.is_finished() {
        std::thread::sleep(Duration::from_millis(100));
    }
    server.shutdown()
}
