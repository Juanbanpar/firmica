//! Frank Morgner `vsmartcard` (`vpcd`) TCP wire protocol implementation.
//!
//! Wire framing (big-endian 2-byte length prefix):
//! - `00 01 00` -> Power Off (no reply)
//! - `00 01 01` -> Power On (no reply)
//! - `00 01 02` -> Reset (no reply)
//! - `00 01 04` -> Get ATR -> reply `<2-byte BE len><ATR bytes>`
//! - `<2-byte BE len><C-APDU>` -> reply `<2-byte BE len><R-APDU>`

use crate::iso7816::Iso7816Card;
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    thread,
    time::Duration,
};

/// Default `vsmartcard` `vpcd` TCP port for virtual reader slot 0.
pub const DEFAULT_VPCD_PORT: u16 = 35963;

/// Decoded packet received from `vpcd`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VpcdCommand {
    /// `0x00` — Power off virtual ICC (no response expected).
    PowerOff,
    /// `0x01` — Power on virtual ICC (no response expected).
    PowerOn,
    /// `0x02` — Warm reset virtual ICC (no response expected).
    Reset,
    /// `0x04` — Request ATR bytes.
    GetAtr,
    /// Raw Command APDU payload.
    Apdu(Vec<u8>),
}

/// Read one length-prefixed frame from `reader`. Returns `Ok(None)` on clean EOF.
pub fn read_vpcd_frame(reader: &mut impl Read) -> io::Result<Option<VpcdCommand>> {
    let mut len_buf = [0u8; 2];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;

    if len == 1 {
        match payload[0] {
            0x00 => return Ok(Some(VpcdCommand::PowerOff)),
            0x01 => return Ok(Some(VpcdCommand::PowerOn)),
            0x02 => return Ok(Some(VpcdCommand::Reset)),
            0x04 => return Ok(Some(VpcdCommand::GetAtr)),
            _ => {}
        }
    }
    Ok(Some(VpcdCommand::Apdu(payload)))
}

/// Write one length-prefixed response frame to `writer`.
pub fn write_vpcd_frame(writer: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    let len = u16::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "vpcd frame exceeds 65535 bytes",
        )
    })?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Serve `vpcd` commands over an already-connected bidirectional stream until EOF.
pub fn serve_stream<S: Read + Write>(stream: &mut S, card: &mut Iso7816Card) -> io::Result<()> {
    while let Some(cmd) = read_vpcd_frame(stream)? {
        match cmd {
            VpcdCommand::PowerOff => card.power_off(),
            VpcdCommand::PowerOn => card.power_on(),
            VpcdCommand::Reset => card.reset(),
            VpcdCommand::GetAtr => {
                let atr = card.atr();
                write_vpcd_frame(stream, atr)?;
            }
            VpcdCommand::Apdu(apdu) => {
                let resp = card.process_apdu(&apdu);
                write_vpcd_frame(stream, &resp)?;
            }
        }
    }
    Ok(())
}

/// Connect to a running `vpcd` listener (`host:port`, typically `127.0.0.1:35963`) and
/// serve `card` in a reconnect loop (matching `vpicc` behavior when `pcscd` restarts).
pub fn connect_and_serve(host: &str, port: u16, card: &mut Iso7816Card) -> io::Result<()> {
    let addr = format!("{host}:{port}");
    loop {
        match TcpStream::connect(&addr) {
            Ok(mut stream) => {
                let _ = stream.set_nodelay(true);
                eprintln!("dnie-sim-vpcd: connected to vpcd at {addr}");
                let _ = serve_stream(&mut stream, card);
                eprintln!("dnie-sim-vpcd: disconnected from {addr}; retrying...");
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(500));
            }
        }
    }
}
