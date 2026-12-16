//! A tiny HTTP server for `scripts/vm-smoke.sh`: the base template has no
//! server of its own, and a published port needs something in the guest to
//! answer. Answers every connection on `0.0.0.0:PORT` with `BODY`. Not part
//! of the guest image; the smoke test builds it for the guest and runs it
//! from the shared workspace.
//!
//! Usage: `smoke_server PORT BODY`

use std::io::{Read, Write};
use std::net::TcpListener;

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(port), Some(body)) = (args.next(), args.next()) else {
        eprintln!("usage: smoke_server PORT BODY");
        std::process::exit(2);
    };
    let port: u16 = port.parse().map_err(std::io::Error::other)?;
    let listener = TcpListener::bind(("0.0.0.0", port))?;
    let reply = format!(
        "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}\n",
        body.len() + 1
    );
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        // The request line is enough; nobody checks the rest.
        let _ = stream.read(&mut [0u8; 1024]);
        let _ = stream.write_all(reply.as_bytes());
    }
    Ok(())
}
