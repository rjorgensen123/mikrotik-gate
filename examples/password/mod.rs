// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reading the device password for the examples, on a Unix terminal: from `/dev/tty` with
//! echo off, or from the first line of `/dev/stdin`; never from the command line. Both
//! examples include this module; it lives in a directory of its own so that cargo does not
//! build it as an example.

use std::io::{Read, Write};

use mikrotik_gate::SecretString;
use zeroize::Zeroizing;

/// Ctrl-C: on the terminal it ends the line and the read, rather than the process, so the
/// terminal's settings are restored on that path too.
const CTRL_C: u8 = 0x03;

/// The most bytes a password may have here: the buffer is allocated once at this size
/// and never grows, so no copy of a part of the password is left behind by a reallocation.
const MAX_PASSWORD: usize = 1024;

/// One line from `reader`, a byte at a time, into a buffer of `MAX_PASSWORD` bytes
/// allocated once, without the line end; the byte `cancel`, when given, ends the read with
/// an error. The buffer and the one-byte read slot are wiped when they are dropped, on
/// every path.
fn read_line(reader: &mut impl Read, cancel: Option<u8>) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        match reader.read(&mut byte[..]) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if Some(byte[0]) == cancel => {
                return Err("the password was not entered".to_string());
            }
            Ok(_) if line.len() == MAX_PASSWORD => {
                // Read and discard the rest of the line, so it is not left for the next
                // read of the terminal; each byte passes through the wiped slot alone.
                while matches!(reader.read(&mut byte[..]),
                    Ok(1) if byte[0] != b'\n' && Some(byte[0]) != cancel)
                {}
                return Err(format!("the password is longer than {MAX_PASSWORD} bytes"));
            }
            Ok(_) => line.push(byte[0]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("cannot read the password: {e}")),
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

/// The password, from the terminal with echo off, or, with `from_stdin`, from the first
/// line of standard input — in an application, its secret store.
///
/// What is wiped: the line is read without buffering — straight from `/dev/tty`, or from
/// `/dev/stdin` rather than through the standard library's buffered stdin — into the
/// fixed buffer of [`read_line`], which is wiped on every error path; on success its bytes
/// move, without a copy, into a `String` and then into the secret type, which wipes that
/// `String` as it takes it. What is not: the terminal's and the kernel's own buffers, the
/// pipe that fed standard input, and the copy the SSH library makes when it logs in.
pub fn read_password(from_stdin: bool) -> Result<SecretString, String> {
    let mut line = if from_stdin {
        let mut stdin = std::fs::File::open("/dev/stdin")
            .map_err(|e| format!("cannot open standard input: {e}"))?;
        read_line(&mut stdin, None)?
    } else {
        let mut tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|e| {
                format!("no terminal to read the password from ({e}); use --password-stdin")
            })?;
        let stty = |tty: &std::fs::File, args: &[&str]| {
            std::process::Command::new("stty")
                .args(args)
                .stdin(tty.try_clone().map_err(|e| e.to_string())?)
                .output()
                .map_err(|e| e.to_string())
                .and_then(|o| {
                    o.status
                        .success()
                        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
                        .ok_or("stty failed".to_string())
                })
        };
        let saved =
            stty(&tty, &["-g"]).map_err(|e| format!("cannot read the terminal's settings: {e}"))?;
        eprint!("password: ");
        let _ = std::io::stderr().flush();
        // Echo off; Ctrl-C sends no signal, and ends the line instead, so the read returns
        // and the saved settings are put back.
        stty(&tty, &["-echo", "-isig", "eol", "^C"])
            .map_err(|e| format!("cannot turn the terminal's echo off: {e}"))?;
        let read = read_line(&mut tty, Some(CTRL_C));
        let restored = stty(&tty, &[&saved]);
        eprintln!();
        let line = read?;
        restored.map_err(|e| format!("cannot turn the terminal's echo back on: {e}"))?;
        line
    };
    let bytes = std::mem::take(&mut *line);
    let text = String::from_utf8(bytes).map_err(|e| {
        drop(Zeroizing::new(e.into_bytes()));
        "the password is not valid UTF-8".to_string()
    })?;
    SecretString::from_string(text).map_err(|e| format!("cannot hold the password: {e}"))
}
