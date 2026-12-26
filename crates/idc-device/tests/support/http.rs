// Integration-test transport only. The parent supplies a connected socket on
// stdin. No listener, DNS, TLS exception or real credential is required.
use super::{fatal, status, Result, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsFd;

pub(super) fn exchange(req: reqwest::Request) -> Result<Value> {
    let bad = |e: std::io::Error| fatal(&format!("fixture I/O {:?}", e.kind()));
    let mut socket =
        std::fs::File::from(std::io::stdin().as_fd().try_clone_to_owned().map_err(bad)?);
    let body = req.body().unwrap().as_bytes().unwrap();
    write!(socket,"POST {} HTTP/1.1\r\nHost: socketpair.invalid\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", req.url().path(), body.len()).map_err(bad)?;
    socket.write_all(body).map_err(bad)?;
    let mut reader = BufReader::new(socket);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(bad)?;
    let code = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap();
    let mut length = None;
    let mut json = false;
    loop {
        line.clear();
        if reader.read_line(&mut line).map_err(bad)? == 0 {
            return Err(fatal("fixture EOF"));
        }
        if line == "\r\n" {
            break;
        }
        if let Some(v) = line.strip_prefix("Content-Length: ") {
            length = v.trim().parse::<usize>().ok();
        }
        json |= line.trim() == "Content-Type: application/json";
    }
    let mut bytes = vec![0; length.filter(|n| *n <= 49152).unwrap()];
    reader.read_exact(&mut bytes).map_err(bad)?;
    status(code, json)?;
    serde_json::from_slice(&bytes).map_err(|_| fatal("invalid JSON"))
}
