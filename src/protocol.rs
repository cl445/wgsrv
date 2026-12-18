use crate::Result;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ipnetwork::{Ipv4Network, Ipv6Network};
use std::fmt;
use std::io::{self, BufRead, Cursor};
use wireguard_control::Key;

pub const PROTOCOL: &str = "WGSRV-PQ/2";
pub const RELEASES_URL: &str = "https://github.com/cl445/wgsrv/releases";
pub const REQUEST_BEGIN: &str = "-----BEGIN WGSRV-PQ/2 REQUEST-----";
pub const REQUEST_END: &str = "-----END WGSRV-PQ/2 REQUEST-----";
pub const RESPONSE_BEGIN: &str = "-----BEGIN WGSRV-PQ/2 RESPONSE-----";
pub const RESPONSE_END: &str = "-----END WGSRV-PQ/2 RESPONSE-----";
pub const MAX_MESSAGE_BYTES: u64 = 8 * 1024;
const MAX_FIELDS: usize = 16;
const BLOCK_END_PREFIX: &str = "-----END ";

#[derive(Debug)]
pub enum MessageError {
    ProtocolMismatch,
    Invalid(String),
    Io(io::Error),
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MessageError::ProtocolMismatch => write!(
                f,
                "The other side does not speak {}, install the same wgsrv release from {} on both sides",
                PROTOCOL, RELEASES_URL
            ),
            MessageError::Invalid(reason) => write!(f, "Invalid message: {}", reason),
            MessageError::Io(e) if is_timeout(e) => write!(f, "Timed out waiting for message"),
            MessageError::Io(e) => write!(f, "{}", e),
        }
    }
}

impl std::error::Error for MessageError {}

impl From<io::Error> for MessageError {
    fn from(e: io::Error) -> Self {
        MessageError::Io(e)
    }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn invalid(reason: impl Into<String>) -> MessageError {
    MessageError::Invalid(reason.into())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    fields: Vec<(String, String)>,
}

impl Message {
    pub fn with(mut self, name: &str, value: impl fmt::Display) -> Self {
        let value = value
            .to_string()
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>();
        self.fields
            .push((name.to_string(), value.trim().to_string()));
        self
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }

    fn require(&self, name: &str) -> Result<&str, MessageError> {
        self.get(name)
            .ok_or_else(|| invalid(format!("missing field {}", name)))
    }

    pub fn encode(&self) -> String {
        let mut text = format!("{}\n", PROTOCOL);
        for (name, value) in &self.fields {
            text.push_str(&format!("{}: {}\n", name, value));
        }
        text.push('\n');
        text
    }

    pub fn read(reader: &mut impl BufRead) -> Result<Self, MessageError> {
        let first = read_line(reader)?.ok_or_else(|| invalid("empty message"))?;
        if first != PROTOCOL {
            return Err(MessageError::ProtocolMismatch);
        }
        let mut message = Message::default();
        loop {
            let line = read_line(reader)?.ok_or_else(|| invalid("unterminated message"))?;
            if line.is_empty() {
                return Ok(message);
            }
            if message.fields.len() == MAX_FIELDS {
                return Err(invalid("too many fields"));
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| invalid(format!("malformed line {:?}", line)))?;
            let name = name.trim();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric()) {
                return Err(invalid(format!("malformed field name {:?}", name)));
            }
            message = message.with(name, value);
        }
    }

    pub fn to_block(&self, begin: &str, end: &str) -> String {
        format!("{}\n{}{}\n", begin, self.encode(), end)
    }

    pub fn from_block(text: &str, begin: &str, end: &str) -> Result<Self, MessageError> {
        let mut lines = text
            .lines()
            .map(str::trim)
            .skip_while(|line| line.is_empty());
        if lines.next() != Some(begin) {
            return Err(MessageError::ProtocolMismatch);
        }
        let mut body = String::new();
        for line in lines {
            if line == end {
                body.push('\n');
                return Message::read(&mut Cursor::new(body));
            }
            if line.starts_with(BLOCK_END_PREFIX) {
                return Err(MessageError::ProtocolMismatch);
            }
            body.push_str(line);
            body.push('\n');
        }
        Err(invalid(format!("missing {}", end)))
    }
}

pub fn read_block(reader: &mut impl BufRead) -> Result<String, MessageError> {
    let mut block = String::new();
    while let Some(line) = read_line(reader)? {
        block.push_str(&line);
        block.push('\n');
        if line.starts_with(BLOCK_END_PREFIX) {
            return Ok(block);
        }
    }
    Err(invalid("input ended before the end marker"))
}

fn read_line(reader: &mut impl BufRead) -> Result<Option<String>, MessageError> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_string()))
}

pub struct Request {
    pub name: String,
    pub public_key: Key,
    pub kem_key: Vec<u8>,
}

impl Request {
    pub fn to_message(&self) -> Message {
        Message::default()
            .with("Type", "request")
            .with("Name", &self.name)
            .with("PublicKey", self.public_key.to_base64())
            .with("KemKey", BASE64.encode(&self.kem_key))
    }

    pub fn from_message(message: &Message) -> Result<Self, MessageError> {
        expect_type(message, "request")?;
        Ok(Self {
            name: message.require("Name")?.to_string(),
            public_key: parse_key(message.require("PublicKey")?)?,
            kem_key: parse_base64(message.require("KemKey")?)?,
        })
    }
}

pub struct Accepted {
    pub address4: Ipv4Network,
    pub address6: Ipv6Network,
    pub allowed4: Ipv4Network,
    pub allowed6: Ipv6Network,
    pub server_public_key: Key,
    pub port: u16,
    pub mtu: u16,
    pub kem_ciphertext: Option<Vec<u8>>,
}

pub enum Response {
    Accepted(Accepted),
    Rejected(String),
}

impl Response {
    pub fn to_message(&self) -> Message {
        match self {
            Response::Rejected(reason) => Message::default()
                .with("Type", "rejected")
                .with("Reason", reason),
            Response::Accepted(accepted) => {
                let message = Message::default()
                    .with("Type", "accepted")
                    .with("Address4", accepted.address4)
                    .with("Address6", accepted.address6)
                    .with("AllowedIPs4", accepted.allowed4)
                    .with("AllowedIPs6", accepted.allowed6)
                    .with("ServerPublicKey", accepted.server_public_key.to_base64())
                    .with("Port", accepted.port)
                    .with("Mtu", accepted.mtu);
                match &accepted.kem_ciphertext {
                    Some(ciphertext) => message.with("KemCiphertext", BASE64.encode(ciphertext)),
                    None => message,
                }
            }
        }
    }

    pub fn from_message(message: &Message) -> Result<Self, MessageError> {
        match message.require("Type")? {
            "rejected" => Ok(Response::Rejected(
                message
                    .get("Reason")
                    .unwrap_or("no reason given")
                    .to_string(),
            )),
            "accepted" => Ok(Response::Accepted(Accepted {
                address4: parse(message.require("Address4")?)?,
                address6: parse(message.require("Address6")?)?,
                allowed4: parse(message.require("AllowedIPs4")?)?,
                allowed6: parse(message.require("AllowedIPs6")?)?,
                server_public_key: parse_key(message.require("ServerPublicKey")?)?,
                port: parse(message.require("Port")?)?,
                mtu: parse(message.require("Mtu")?)?,
                kem_ciphertext: message.get("KemCiphertext").map(parse_base64).transpose()?,
            })),
            other => Err(invalid(format!("unexpected type {:?}", other))),
        }
    }
}

fn expect_type(message: &Message, expected: &str) -> Result<(), MessageError> {
    let actual = message.require("Type")?;
    if actual == expected {
        Ok(())
    } else {
        Err(invalid(format!("expected {}, got {}", expected, actual)))
    }
}

fn parse<T: std::str::FromStr>(value: &str) -> Result<T, MessageError> {
    value
        .parse()
        .map_err(|_| invalid(format!("invalid value {:?}", value)))
}

fn parse_key(value: &str) -> Result<Key, MessageError> {
    Key::from_base64(value).map_err(|_| invalid("invalid key"))
}

fn parse_base64(value: &str) -> Result<Vec<u8>, MessageError> {
    BASE64.decode(value).map_err(|_| invalid("invalid base64"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request {
        Request {
            name: "laptop".to_string(),
            public_key: Key::generate_private().get_public(),
            kem_key: vec![1, 2, 3],
        }
    }

    #[test]
    fn round_trips_request() {
        let message = request().to_message();

        let parsed = Message::read(&mut Cursor::new(message.encode())).unwrap();

        assert_eq!(parsed, message);
        assert_eq!(
            Request::from_message(&parsed).unwrap().kem_key,
            vec![1, 2, 3]
        );
    }

    #[test]
    fn round_trips_accepted_response() {
        let response = Response::Accepted(Accepted {
            address4: "10.0.0.2/24".parse().unwrap(),
            address6: "fd00::2/64".parse().unwrap(),
            allowed4: "10.0.0.0/24".parse().unwrap(),
            allowed6: "fd00::/64".parse().unwrap(),
            server_public_key: Key::zero(),
            port: 51820,
            mtu: 1280,
            kem_ciphertext: Some(vec![9; 4]),
        });
        let message = response.to_message();

        let Response::Accepted(parsed) = Response::from_message(&message).unwrap() else {
            panic!("expected accepted response");
        };

        assert_eq!(parsed.address4.to_string(), "10.0.0.2/24");
        assert_eq!(parsed.kem_ciphertext, Some(vec![9; 4]));
    }

    #[test]
    fn rejects_other_protocols() {
        let result = Message::read(&mut Cursor::new("laptop\nAAAA\n"));

        assert!(matches!(result, Err(MessageError::ProtocolMismatch)));
    }

    #[test]
    fn rejects_unterminated_and_oversized_messages() {
        assert!(Message::read(&mut Cursor::new(format!("{PROTOCOL}\nName: x\n"))).is_err());
        let many = (0..=MAX_FIELDS)
            .map(|i| format!("F{i}: x\n"))
            .collect::<String>();
        assert!(Message::read(&mut Cursor::new(format!("{PROTOCOL}\n{many}\n"))).is_err());
    }

    #[test]
    fn sanitizes_control_characters() {
        let message = Message::default().with("Reason", "evil\nType: accepted");

        assert_eq!(message.encode().lines().count(), 3);
    }

    #[test]
    fn reads_block_with_whitespace_and_crlf() {
        let message = request().to_message();
        let block = message
            .to_block(REQUEST_BEGIN, REQUEST_END)
            .lines()
            .map(|line| format!("  {}  \r\n", line))
            .collect::<String>();

        let text = read_block(&mut Cursor::new(format!("\n{block}\ntrailing\n"))).unwrap();

        assert_eq!(
            Message::from_block(&text, REQUEST_BEGIN, REQUEST_END).unwrap(),
            message
        );
    }

    #[test]
    fn rejects_foreign_block() {
        let text = "-----BEGIN WGSRV CLIENT REQUEST-----\nName: laptop\n-----END WGSRV CLIENT REQUEST-----\n";

        let block = read_block(&mut Cursor::new(text)).unwrap();

        assert!(matches!(
            Message::from_block(&block, REQUEST_BEGIN, REQUEST_END),
            Err(MessageError::ProtocolMismatch)
        ));
    }
}
