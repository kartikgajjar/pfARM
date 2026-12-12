//! Handshake capture: a packet socket on one interface with a classic BPF filter, so the kernel
//! passes only the first-packet signatures pfarm's classifier reads (TLS ClientHellos, HTTP
//! request lines, SSH banners, WireGuard handshakes, OpenVPN hard resets, QUIC long headers,
//! IKEv2, STUN, sampled RTP headers, BitTorrent handshakes, uTP SYNs and DHT queries, RDP
//! connection requests, SMB negotiation, MQTT CONNECT; see [`filter`]) and drops bulk data,
//! and a bounded ring of their bytes. Cleartext payloads are cut to what the classifier needs
//! before they reach the ring (in the filter's accept length, and for HTTP in [`trim`]; the
//! per-protocol list is above `KEEP_BT`), and one flow keeps at most `MAX_PER_FLOW` packets
//! between two answers. The helper never parses or logs packet contents: it reads fixed header offsets,
//! copies bytes into the ring and hands them, hex-encoded, to pfarm, which parses them
//! unprivileged (crate pfarm-classify).
//!
//! The socket, the filter attach and the reading thread exist on Linux only; the filter
//! program, the ring and the answer are plain data and are tested on any system.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

/// Most packets held between two answers; when full, the oldest is dropped (and counted).
pub const MAX_PACKETS: usize = 2048;
/// Most bytes kept of one packet (from the IP header on): one packet of a 1500-byte MTU.
pub const MAX_PACKET: usize = 1500;
/// Longest interface name (IFNAMSIZ without the final NUL).
const MAX_IF_NAME: usize = 15;

/// Whether capture runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Not asked for (no `--capture-if`).
    Off,
    On,
    /// Asked for, but the socket could not be opened (shown to pfarm, never retried).
    Failed,
}

impl State {
    fn word(self) -> &'static str {
        match self {
            State::Off => "off",
            State::On => "on",
            State::Failed => "failed",
        }
    }
}

/// Most packets of one flow (either direction) kept between two answers (security review
/// PF-2, finding PF2-S2): the classifier reads at most 4 payloads of a flow, and a flow that
/// sends more matching packets cannot push other flows' handshakes out of the ring.
pub const MAX_PER_FLOW: u8 = 4;
/// Most flows counted between two answers. A packet of a new flow when the table is full is
/// not kept (and counted as evicted). The table is emptied at each answer.
pub const MAX_FLOWS: usize = 2 * MAX_PACKETS;

/// A flow from fixed header offsets: the IP protocol, then the two endpoints (address padded to
/// 16 bytes, port), the lower first, so both directions are one flow. Packets whose headers do
/// not give one share the all-zero key.
type FlowKey = [u8; 37];

fn flow_key(p: &[u8]) -> FlowKey {
    let mut key = [0u8; 37];
    let fields = match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => {
            let l4 = usize::from(p[0] & 0x0f) * 4;
            p.get(l4..l4 + 4)
                .map(|ports| (p[9], &p[12..16], &p[16..20], ports))
        }
        Some(6) if p.len() >= 44 => Some((p[6], &p[8..24], &p[24..40], &p[40..44])),
        _ => None,
    };
    let Some((proto, src, dst, ports)) = fields else {
        return key;
    };
    let mut a = [0u8; 18];
    let mut b = [0u8; 18];
    a[..src.len()].copy_from_slice(src);
    a[16..].copy_from_slice(&ports[..2]);
    b[..dst.len()].copy_from_slice(dst);
    b[16..].copy_from_slice(&ports[2..]);
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    key[0] = proto;
    key[1..19].copy_from_slice(&lo);
    key[19..].copy_from_slice(&hi);
    key
}

/// Captured packets since the last answer, oldest first.
#[derive(Debug, Default)]
pub struct Ring {
    packets: VecDeque<Vec<u8>>,
    dropped: u64,
    /// Packets of each flow kept since the last answer (at most `MAX_FLOWS` flows).
    per_flow: HashMap<FlowKey, u8>,
    /// Packets not kept because their flow had `MAX_PER_FLOW` already or the table was full.
    evicted: u64,
}

impl Ring {
    /// Keeps the first `MAX_PACKET` bytes of `packet` ([`trim`]med), unless its flow already
    /// has `MAX_PER_FLOW` packets since the last answer; drops the oldest when full.
    pub fn push(&mut self, packet: &[u8]) {
        let key = flow_key(packet);
        let full = self.per_flow.len() >= MAX_FLOWS;
        match self.per_flow.get_mut(&key) {
            Some(n) if *n < MAX_PER_FLOW => *n += 1,
            None if !full => {
                self.per_flow.insert(key, 1);
            }
            _ => {
                self.evicted += 1;
                return;
            }
        }
        if self.packets.len() >= MAX_PACKETS {
            self.packets.pop_front();
            self.dropped += 1;
        }
        let packet = trim(packet);
        self.packets
            .push_back(packet[..packet.len().min(MAX_PACKET)].to_vec());
    }

    /// Everything held, the count dropped and the count evicted, and starts again empty.
    pub fn take(&mut self) -> (Vec<Vec<u8>>, u64, u64) {
        let dropped = std::mem::take(&mut self.dropped);
        let evicted = std::mem::take(&mut self.evicted);
        self.per_flow = HashMap::new();
        (std::mem::take(&mut self.packets).into(), dropped, evicted)
    }
}

/// The capture state and its ring, shared by the reading thread and the request handler.
#[derive(Debug, Clone)]
pub struct Capture {
    pub state: State,
    pub ring: Arc<Mutex<Ring>>,
}

impl Capture {
    pub fn new(state: State) -> Capture {
        Capture {
            state,
            ring: Arc::new(Mutex::new(Ring::default())),
        }
    }

    /// The answer to `handshakes`: a header line, then one line of lower-case hex per packet
    /// captured since the last answer, oldest first:
    ///
    /// ```text
    /// handshakes capture=on packets=2 dropped=0 evicted=0
    /// 4500...
    /// 6000...
    /// ```
    ///
    /// `capture` is `on`, `off` (no `--capture-if`: never any packets) or `failed`; `dropped`
    /// counts packets pushed out of the full ring since the last answer; `evicted` counts
    /// packets not kept because their flow already had `MAX_PER_FLOW` packets (or the flow
    /// table was full) since the last answer.
    pub fn answer(&self) -> Vec<u8> {
        let (packets, dropped, evicted) = self
            .ring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let mut out = format!(
            "handshakes capture={} packets={} dropped={dropped} evicted={evicted}\n",
            self.state.word(),
            packets.len()
        )
        .into_bytes();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for p in &packets {
            out.reserve(p.len() * 2 + 1);
            for b in p {
                out.push(HEX[usize::from(b >> 4)]);
                out.push(HEX[usize::from(b & 0x0f)]);
            }
            out.push(b'\n');
        }
        out
    }
}

/// An interface name the kernel could have: 1 to 15 bytes of letters, digits, `.`, `-`, `_`.
pub fn valid_if_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_IF_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// One classic BPF instruction (`struct sock_filter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Classic BPF opcodes (linux/filter.h, linux/bpf_common.h).
pub mod op {
    pub const LD: u16 = 0x00;
    pub const LDX: u16 = 0x01;
    pub const ST: u16 = 0x02;
    pub const STX: u16 = 0x03;
    pub const ALU: u16 = 0x04;
    pub const JMP: u16 = 0x05;
    pub const RET: u16 = 0x06;
    pub const MISC: u16 = 0x07;
    pub const W: u16 = 0x00;
    pub const H: u16 = 0x08;
    pub const B: u16 = 0x10;
    pub const IMM: u16 = 0x00;
    pub const ABS: u16 = 0x20;
    pub const IND: u16 = 0x40;
    pub const MEM: u16 = 0x60;
    pub const MSH: u16 = 0xa0;
    pub const ADD: u16 = 0x00;
    pub const AND: u16 = 0x50;
    pub const RSH: u16 = 0x70;
    pub const JA: u16 = 0x00;
    pub const JEQ: u16 = 0x10;
    pub const JGT: u16 = 0x20;
    pub const JGE: u16 = 0x30;
    pub const JSET: u16 = 0x40;
    pub const K: u16 = 0x00;
    pub const X: u16 = 0x08;
    pub const TAX: u16 = 0x00;
    pub const TXA: u16 = 0x80;
    /// RET source: the accumulator.
    pub const A: u16 = 0x10;
}

/// One line of the filter source: an instruction, a conditional jump to labels, or a label.
enum Line {
    I(u16, u32),
    /// Conditional jump: code, k, label if true, label if false ("" is the next line).
    J(u16, u32, &'static str, &'static str),
    /// Unconditional jump to a label.
    Ja(&'static str),
    L(&'static str),
}

/// Bytes the filter keeps of a packet it passes whole (and the most it keeps of any packet).
const ACCEPT: u32 = MAX_PACKET as u32;

// What is kept of each first packet (security review PF-2, finding PF2-S1). Only what the
// classifier needs reaches the ring, so cleartext secrets after it never leave the kernel or,
// for HTTP, the helper:
// - TLS ClientHello and QUIC Initial: whole (up to `MAX_PACKET`): the server name lookup reads
//   the whole hello (and decrypts the Initial).
// - SSH banner, WireGuard and OpenVPN handshakes, IKEv2, STUN, RTP, uTP SYN, SMB NEGOTIATE:
//   whole, as before (no cleartext credentials in them).
// - BitTorrent peer handshake: `KEEP_BT` = 20 payload bytes, the length byte and `BitTorrent
//   protocol` (the info hash and peer ID after them are dropped). Cut in the kernel.
// - MQTT CONNECT: the fixed header (0x10 and a remaining length of 1 or 2 bytes), the protocol
//   name (6 bytes), the level and the connect flags byte (`KEEP_MQTT_1` = 10 or `KEEP_MQTT_2` =
//   11 payload bytes). The MQTT dissector needs the flags byte (its reserved bit must be 0);
//   the keep alive, client ID, will, user name and password are dropped. Cut in the kernel.
// - RDP connection request: the TPKT header (4) and the X.224 connection request fixed part
//   (7), `KEEP_RDP` = 11 payload bytes; the `Cookie: mstshash=` line (a user name) and the
//   negotiation request are dropped. Cut in the kernel.
// - DHT query: `KEEP_DHT` = 12 payload bytes, `d1:ad2:id20:`; the node ID, the query
//   arguments (an info hash) and the rest are dropped. Cut in the kernel.
// - HTTP request: the request line, up to and including its first LF (no header lines, so no
//   Cookie or Authorization). A request line has no fixed length and a classic BPF program
//   cannot search, so the kernel passes up to `MAX_PACKET` and the helper cuts ([`trim`]).
const KEEP_BT: u32 = 20;
const KEEP_MQTT_1: u32 = 1 + 1 + 6 + 1 + 1;
const KEEP_MQTT_2: u32 = 1 + 2 + 6 + 1 + 1;
const KEEP_RDP: u32 = 4 + 7;
const KEEP_DHT: u32 = 12;

/// Where the TCP payload of an IP packet starts, from the fixed header fields only (IPv4 header
/// length, IPv6 fixed header with TCP right after it, TCP data offset). None when the packet is
/// not TCP or is too short.
fn tcp_payload_start(p: &[u8]) -> Option<usize> {
    let l4 = match p.first()? >> 4 {
        4 if *p.get(9)? == 6 => usize::from(p[0] & 0x0f) * 4,
        6 if *p.get(6)? == 6 => 40,
        _ => return None,
    };
    let start = l4 + usize::from(p.get(l4 + 12)? >> 4) * 4;
    (start <= p.len()).then_some(start)
}

/// The part of a captured packet kept in the ring. An HTTP request (a TCP payload starting
/// with one of the method words the filter matched) is cut after the first LF of its payload:
/// the request line stays, the header lines go. Every other packet comes back unchanged (the
/// kernel filter already cut it). The bytes are compared with the filter's words and with LF,
/// nothing else is read; nothing is logged.
pub fn trim(p: &[u8]) -> &[u8] {
    let Some(start) = tcp_payload_start(p) else {
        return p;
    };
    let Some(first) = p.get(start..start + 4) else {
        return p;
    };
    if !HTTP_WORDS.iter().any(|w| first == &w[..]) {
        return p;
    }
    match p[start..].iter().position(|b| *b == b'\n') {
        Some(lf) => &p[..start + lf + 1],
        None => p, // the request line fills the packet: no header line in it
    }
}

/// HTTP/1.x request methods (RFC 9110 section 9), as the first 4 bytes of a request line.
const HTTP_WORDS: [&[u8; 4]; 9] = [
    b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC", b"CONN", b"TRAC",
];
/// An SSH identification string (RFC 4253 section 4.2).
const SSH_WORD: &[u8; 4] = b"SSH-";
/// QUIC versions with a known Initial (RFC 9000, RFC 9369).
const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;
/// WireGuard handshake initiation and response: type byte, three zero bytes (little-endian
/// type), and the UDP length of the exact message size (148 and 92 bytes plus 8).
const WG_INITIATION: u32 = 0x0100_0000;
const WG_RESPONSE: u32 = 0x0200_0000;
const WG_INITIATION_UDP: u32 = 8 + 148;
const WG_RESPONSE_UDP: u32 = 8 + 92;
/// OpenVPN hard reset first bytes (opcode << 3, key ID 0): client v1, server v1, client v2,
/// server v2, client v3.
const OVPN_CLIENT_V1: u32 = 1 << 3;
const OVPN_SERVER_V1: u32 = 2 << 3;
const OVPN_CLIENT_V2: u32 = 7 << 3;
const OVPN_SERVER_V2: u32 = 8 << 3;
const OVPN_CLIENT_V3: u32 = 10 << 3;
const OVPN_PORT: u32 = 1194;
/// UDP lengths of an OpenVPN hard reset: 14 to 1024 bytes of payload.
const OVPN_UDP_MIN: u32 = 8 + 14;
const OVPN_UDP_MAX: u32 = 8 + 1024;
/// BitTorrent peer handshake (BEP 3): the byte 19 and `Bit`.
const BT_WORD: &[u8; 4] = b"\x13Bit";
/// MQTT CONNECT fixed-header byte and the protocol name (MQTT 3.1.1 and 5.0 section 3.1).
const MQTT_CONNECT: u32 = 0x10;
const MQTT_WORD: &[u8; 4] = b"MQTT";
/// TPKT version (RFC 1006) and the X.224 connection request code (MS-RDPBCGR 2.2.1.1).
const TPKT_VERSION: u32 = 3;
const X224_CR: u32 = 0xe0;
/// SMB2 and SMB1 protocol IDs (MS-SMB2 2.2.1, MS-CIFS 2.2.3.1), the SMB1 NEGOTIATE command.
const SMB2_MAGIC: &[u8; 4] = b"\xfeSMB";
const SMB1_MAGIC: &[u8; 4] = b"\xffSMB";
const SMB1_NEGOTIATE: u32 = 0x72;
/// IKE ports (RFC 7296 section 2, RFC 3948) and the IKEv2 version byte.
const IKE_PORT: u32 = 500;
const NAT_T_PORT: u32 = 4500;
const IKE_V2: u32 = 0x20;
/// STUN magic cookie and header size (RFC 8489 section 5).
const STUN_COOKIE: u32 = 0x2112_a442;
const STUN_HEADER: u32 = 20;
/// RTP fixed header size and the media payload types (RFC 3550, RFC 3551).
const RTP_HEADER: u32 = 12;
const RTP_STATIC_MAX: u32 = 34;
const RTP_DYNAMIC_MIN: u32 = 96;
/// A DHT query (BEP 5) starts `d1:ad2:i`.
const DHT_WORD: &[u8; 4] = b"d1:a";
const DHT_WORD2: &[u8; 4] = b"d2:i";
/// uTP SYN (BEP 29): type 4, version 1; UDP lengths of its 20-byte header plus extensions.
const UTP_SYN: u32 = 0x41;
const UTP_UDP_MIN: u32 = 8 + 20;
const UTP_UDP_MAX: u32 = 8 + 60;

fn word(w: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*w)
}

/// The kernel filter, for a packet socket of type SOCK_DGRAM (the packet starts at the IP
/// header). In either direction, on any port unless a port is named, it passes:
/// - TCP whose payload starts with a TLS handshake record (type 22, version 3.x) holding a
///   ClientHello (handshake type 1), an HTTP/1.x request method, `SSH-`, the BitTorrent
///   handshake (`\x13Bit`), an MQTT CONNECT (0x10, then `MQTT` after a remaining length of one
///   or two bytes), an RDP connection request (TPKT version 3, an X.224 connection request,
///   the TPKT length ending at the IP length), an SMB2 or SMB1 NEGOTIATE (type 0, then the
///   magic and the NEGOTIATE command; other SMB commands, READ among them, are dropped), or an
///   OpenVPN hard reset (a 2-byte length that matches the IP length exactly, then a hard reset
///   opcode);
/// - UDP whose payload is IKEv2 (version 2.0, from or to port 500, or behind the non-ESP
///   marker from or to port 4500; ESP on 4500 and the NAT keepalive are dropped), a QUIC long
///   header (first two bits set) of version 1 or 2, a WireGuard handshake initiation or
///   response of its exact size, a DHT query (`d1:ad2:i`), a STUN message (two zero bits and
///   the magic cookie), a uTP SYN (0x41, no timestamp difference, 20 to 60 bytes), an RTP
///   header with a media payload type whose sequence number ends in 0x00 (one packet in 256
///   of a stream: a stateless filter cannot tell a stream's first packets, and two sampled
///   headers are what the RTP dissector needs), or an OpenVPN hard reset of 14 to 1024
///   bytes. OpenVPN resets pass only to or from port 1194, except the client v2 reset (0x38)
///   in its plain layout (empty ACK array, packet ID 0), which passes on any port;
///
/// over IPv4 (first fragments only) and IPv6 (TCP or UDP right after the fixed header).
/// Everything else (TCP data mid-stream, BitTorrent pieces, SMB reads, QUIC short headers,
/// WireGuard data, ESP, most RTP media), and any packet too short for a load, is dropped in the
/// kernel. mDNS, SSDP, DHCP, DNS and NTP are not passed: a port names them (design PF-2 D1).
/// M[0] holds the end of the IP packet (from the IP length, not the frame, which may carry
/// padding); M[1] the start of the TCP payload.
pub fn filter() -> Vec<Insn> {
    use op::*;
    use Line::{Ja, I, J, L};
    let mut src = vec![
        // IP version from the first nibble.
        I(LD | B | ABS, 0),
        I(ALU | RSH | K, 4),
        J(JMP | JEQ | K, 4, "v4", ""),
        J(JMP | JEQ | K, 6, "v6", "drop"),
        L("v4"),
        I(LD | H | ABS, 6),
        J(JMP | JSET | K, 0x1fff, "drop", ""), // a later fragment
        I(LD | H | ABS, 2),
        I(ST, 0), // M[0] = end of the packet
        I(LD | B | ABS, 9),
        J(JMP | JEQ | K, 6, "v4tcp", ""),
        J(JMP | JEQ | K, 17, "v4udp", "drop"),
        L("v4tcp"),
        I(LDX | B | MSH, 0), // X = IPv4 header length
        I(LD | B | IND, 12),
        I(ALU | AND | K, 0xf0),
        I(ALU | RSH | K, 2), // A = TCP header length
        I(ALU | ADD | X, 0),
        I(MISC | TAX, 0), // X = start of the TCP payload
        Ja("tcp"),
        L("v4udp"),
        I(LDX | B | MSH, 0), // X = start of the UDP header
        Ja("udp"),
        L("v6"),
        I(LD | H | ABS, 4),
        I(ALU | ADD | K, 40),
        I(ST, 0), // M[0] = end of the packet
        I(LD | B | ABS, 6),
        J(JMP | JEQ | K, 6, "v6tcp", ""),
        J(JMP | JEQ | K, 17, "v6udp", "drop"),
        L("v6tcp"),
        I(LD | B | ABS, 52),
        I(ALU | AND | K, 0xf0),
        I(ALU | RSH | K, 2),
        I(ALU | ADD | K, 40),
        I(MISC | TAX, 0),
        Ja("tcp"),
        L("v6udp"),
        I(LDX | IMM, 40),
        Ja("udp"),
        // TCP, X = start of the payload.
        L("tcp"),
        I(STX, 1), // M[1] = start of the TCP payload, to restore X after a length check
        I(LD | B | IND, 0),
        J(JMP | JEQ | K, 22, "tls", ""),
        I(LD | W | IND, 0),
    ];
    for w in HTTP_WORDS.iter().copied().chain([SSH_WORD]) {
        src.push(J(JMP | JEQ | K, word(w), "accept", ""));
    }
    src.push(J(JMP | JEQ | K, word(BT_WORD), "bt", ""));
    src.extend([
        I(LD | B | IND, 0),
        J(JMP | JEQ | K, MQTT_CONNECT, "mqtt", ""),
        J(JMP | JEQ | K, TPKT_VERSION, "rdp", ""),
        J(JMP | JEQ | K, 0, "smb", "ovtcp0"),
        // SMB: the session message type 0 and a 24-bit length, then the SMB2 or SMB1 magic;
        // only NEGOTIATE passes (SMB2 command 0 at payload byte 16, SMB1 command 0x72 at 8).
        L("smb"),
        I(LD | W | IND, 4),
        J(JMP | JEQ | K, word(SMB2_MAGIC), "smb2", ""),
        J(JMP | JEQ | K, word(SMB1_MAGIC), "smb1", "ovtcp0"),
        L("smb2"),
        I(LD | H | IND, 16),
        J(JMP | JEQ | K, 0, "accept", "ovtcp0"),
        L("smb1"),
        I(LD | B | IND, 8),
        J(JMP | JEQ | K, SMB1_NEGOTIATE, "accept", "ovtcp0"),
        // MQTT CONNECT: the protocol name after a remaining length of one or two bytes.
        L("mqtt"),
        I(LD | W | IND, 4),
        J(JMP | JEQ | K, word(MQTT_WORD), "mqtt1", ""),
        I(LD | W | IND, 5),
        J(JMP | JEQ | K, word(MQTT_WORD), "mqtt2", "ovtcp0"),
        // RDP: TPKT version 3, reserved 0, an X.224 connection request, and the TPKT length
        // ending exactly at the end of the IP packet.
        L("rdp"),
        I(LD | B | IND, 1),
        J(JMP | JEQ | K, 0, "", "rdpx"),
        I(LD | B | IND, 5),
        I(ALU | AND | K, 0xf0),
        J(JMP | JEQ | K, X224_CR, "", "rdpx"),
        I(LD | H | IND, 2),
        I(ALU | ADD | X, 0),
        I(LDX | MEM, 0),
        J(JMP | JEQ | X, 0, "rdpcut", "rdpx"),
        L("rdpx"),
        I(LDX | MEM, 1), // X = start of the TCP payload again
        // OpenVPN over TCP: a 2-byte length (its first byte may be 0 or 3), then the opcode.
        L("ovtcp0"),
        I(LD | B | IND, 2),
        J(JMP | JEQ | K, OVPN_CLIENT_V1, "ovtcp", ""),
        J(JMP | JEQ | K, OVPN_SERVER_V1, "ovtcp", ""),
        J(JMP | JEQ | K, OVPN_CLIENT_V2, "ovtcp", ""),
        J(JMP | JEQ | K, OVPN_SERVER_V2, "ovtcp", ""),
        J(JMP | JEQ | K, OVPN_CLIENT_V3, "ovtcp", "drop"),
        L("ovtcp"),
        I(LD | H | IND, 0), // the OpenVPN length prefix
        I(ALU | ADD | K, 2),
        I(ALU | ADD | X, 0), // where the packet ends if the prefix is right
        I(LDX | MEM, 0),
        J(JMP | JEQ | X, 0, "accept", "drop"),
        L("tls"),
        I(LD | B | IND, 1),
        J(JMP | JEQ | K, 3, "", "drop"), // version 3.x
        I(LD | B | IND, 5),
        J(JMP | JEQ | K, 1, "accept", "drop"), // ClientHello
        // UDP, X = start of the UDP header, the payload at X + 8.
        L("udp"),
        I(LD | H | IND, 0),
        J(JMP | JEQ | K, IKE_PORT, "ike", ""),
        J(JMP | JEQ | K, NAT_T_PORT, "natt", ""),
        I(LD | H | IND, 2),
        J(JMP | JEQ | K, IKE_PORT, "ike", ""),
        J(JMP | JEQ | K, NAT_T_PORT, "natt", "udp2"),
        // IKEv2 on 500: version 2.0 at header byte 17.
        L("ike"),
        I(LD | B | IND, 8 + 17),
        J(JMP | JEQ | K, IKE_V2, "accept", "udp2"),
        // On 4500: the non-ESP marker and IKEv2 behind it pass; the marker alone (a short
        // keepalive) does not; ESP (a non-zero SPI) goes on to the other signatures.
        L("natt"),
        I(LD | W | IND, 8),
        J(JMP | JEQ | K, 0, "", "udp2"),
        I(LD | B | IND, 8 + 4 + 17),
        J(JMP | JEQ | K, IKE_V2, "accept", "drop"),
        L("udp2"),
        I(LD | B | IND, 8),
        I(ALU | AND | K, 0xc0),
        J(JMP | JEQ | K, 0xc0, "quic", ""),
        J(JMP | JEQ | K, 0x80, "rtp", ""),
        I(LD | W | IND, 8),
        J(JMP | JEQ | K, WG_INITIATION, "wg1", ""),
        J(JMP | JEQ | K, WG_RESPONSE, "wg2", ""),
        J(JMP | JEQ | K, word(DHT_WORD), "dht", ""),
        I(LD | W | IND, 12),
        J(JMP | JEQ | K, STUN_COOKIE, "stun", ""),
        I(LD | B | IND, 8),
        J(JMP | JEQ | K, UTP_SYN, "utp", ""),
        J(JMP | JEQ | K, OVPN_CLIENT_V2, "ov38", ""),
        J(JMP | JEQ | K, OVPN_CLIENT_V1, "ov1194", ""),
        J(JMP | JEQ | K, OVPN_SERVER_V1, "ov1194", ""),
        J(JMP | JEQ | K, OVPN_SERVER_V2, "ov1194", ""),
        J(JMP | JEQ | K, OVPN_CLIENT_V3, "ov1194", "drop"),
        // RTP, one packet in 256 of a stream (sequence number low byte 0), with a media
        // payload type: two of them name the stream; the rest of the media is dropped.
        L("rtp"),
        I(LD | H | IND, 4),
        J(JMP | JGE | K, 8 + RTP_HEADER, "", "drop"),
        I(LD | B | IND, 8 + 3),
        J(JMP | JEQ | K, 0, "", "drop"),
        I(LD | B | IND, 8 + 1),
        I(ALU | AND | K, 0x7f),
        J(JMP | JGT | K, RTP_STATIC_MAX, "", "accept"),
        J(JMP | JGE | K, RTP_DYNAMIC_MIN, "accept", "drop"),
        // A DHT query: `d1:ad2:id20:`.
        L("dht"),
        I(LD | W | IND, 12),
        J(JMP | JEQ | K, word(DHT_WORD2), "dhtcut", "drop"),
        // (cut after `d1:ad2:id20:`, before the node ID)
        // STUN: two zero bits, then the magic cookie, at least a header long.
        L("stun"),
        I(LD | B | IND, 8),
        J(JMP | JSET | K, 0xc0, "drop", ""),
        I(LD | H | IND, 4),
        J(JMP | JGE | K, 8 + STUN_HEADER, "accept", "drop"),
        // A uTP SYN: extension 0 to 2, no timestamp difference yet, 20 to 60 bytes.
        L("utp"),
        I(LD | B | IND, 8 + 1),
        J(JMP | JGT | K, 2, "drop", ""),
        I(LD | W | IND, 8 + 8),
        J(JMP | JEQ | K, 0, "", "drop"),
        I(LD | H | IND, 4),
        J(JMP | JGE | K, UTP_UDP_MIN, "", "drop"),
        J(JMP | JGT | K, UTP_UDP_MAX, "drop", "accept"),
        // OpenVPN client v2 reset (0x38) off port 1194: only the plain layout (no tls-auth or
        // tls-crypt): session ID, an empty ACK array, packet ID 0.
        L("ov38"),
        I(LD | H | IND, 0),
        J(JMP | JEQ | K, OVPN_PORT, "ovudp", ""),
        I(LD | H | IND, 2),
        J(JMP | JEQ | K, OVPN_PORT, "ovudp", ""),
        I(LD | B | IND, 8 + 9),
        J(JMP | JEQ | K, 0, "", "drop"),
        I(LD | W | IND, 8 + 10),
        J(JMP | JEQ | K, 0, "ovudp", "drop"),
        // Every other OpenVPN reset only to or from port 1194.
        L("ov1194"),
        I(LD | H | IND, 0),
        J(JMP | JEQ | K, OVPN_PORT, "ovudp", ""),
        I(LD | H | IND, 2),
        J(JMP | JEQ | K, OVPN_PORT, "ovudp", "drop"),
        L("ovudp"),
        I(LD | H | IND, 4), // UDP length
        J(JMP | JGE | K, OVPN_UDP_MIN, "", "drop"),
        J(JMP | JGT | K, OVPN_UDP_MAX, "drop", "accept"),
        L("wg1"),
        I(LD | H | IND, 4),
        J(JMP | JEQ | K, WG_INITIATION_UDP, "accept", "drop"),
        L("wg2"),
        I(LD | H | IND, 4),
        J(JMP | JEQ | K, WG_RESPONSE_UDP, "accept", "drop"),
        L("quic"),
        I(LD | W | IND, 9),
        J(JMP | JEQ | K, QUIC_V1, "accept", ""),
        J(JMP | JEQ | K, QUIC_V2, "accept", "drop"),
        // Trimmed accepts (see `KEEP_*`): RET A, A = X + the bytes kept after X.
        L("bt"),
        I(MISC | TXA, 0),
        I(ALU | ADD | K, KEEP_BT),
        I(RET | A, 0),
        L("mqtt1"),
        I(MISC | TXA, 0),
        I(ALU | ADD | K, KEEP_MQTT_1),
        I(RET | A, 0),
        L("mqtt2"),
        I(MISC | TXA, 0),
        I(ALU | ADD | K, KEEP_MQTT_2),
        I(RET | A, 0),
        L("rdpcut"),
        I(LDX | MEM, 1), // X = start of the TCP payload again
        I(MISC | TXA, 0),
        I(ALU | ADD | K, KEEP_RDP),
        I(RET | A, 0),
        L("dhtcut"),
        I(MISC | TXA, 0), // X = start of the UDP header
        I(ALU | ADD | K, 8 + KEEP_DHT),
        I(RET | A, 0),
        L("accept"),
        I(RET | K, ACCEPT),
        L("drop"),
        I(RET | K, 0),
    ]);
    assemble(&src)
}

/// Resolves labels into the forward offsets classic BPF uses.
fn assemble(src: &[Line]) -> Vec<Insn> {
    let mut at = std::collections::HashMap::new();
    let mut n = 0usize;
    for line in src {
        match line {
            Line::L(name) => {
                at.insert(*name, n);
            }
            _ => n += 1,
        }
    }
    let mut out = Vec::with_capacity(n);
    let offset = |from: usize, label: &str| -> usize {
        if label.is_empty() {
            return 0;
        }
        let to = at[label];
        assert!(to > from, "backward jump to {label}");
        to - from - 1
    };
    for line in src {
        let here = out.len();
        match *line {
            Line::I(code, k) => out.push(Insn {
                code,
                jt: 0,
                jf: 0,
                k,
            }),
            Line::J(code, k, t, f) => out.push(Insn {
                code,
                jt: u8::try_from(offset(here, t)).expect("jump too far"),
                jf: u8::try_from(offset(here, f)).expect("jump too far"),
                k,
            }),
            Line::Ja(t) => out.push(Insn {
                code: op::JMP | op::JA,
                jt: 0,
                jf: 0,
                k: offset(here, t) as u32,
            }),
            Line::L(_) => {}
        }
    }
    out
}

/// The packet socket and its reading thread. The only unsafe code of the helper is here: the
/// three libc calls that have no safe std form (socket, setsockopt, bind) and if_nametoindex.
#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use std::ffi::CString;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    fn os_error(what: &str) -> String {
        format!("{what}: {}", std::io::Error::last_os_error())
    }

    /// Opens a packet socket on `ifname` with the filter attached before it is bound, so no
    /// unfiltered packet is ever queued on it.
    pub fn open(ifname: &str) -> Result<std::fs::File, String> {
        if !valid_if_name(ifname) {
            return Err("bad interface name".to_string());
        }
        let c_name = CString::new(ifname).map_err(|_| "bad interface name".to_string())?;
        // SAFETY: c_name is a valid NUL-terminated string that lives across the call.
        let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if index == 0 {
            return Err(os_error("no such interface"));
        }
        // Protocol 0: the socket receives nothing until it is bound below.
        // SAFETY: plain system call with constant arguments; the result is checked.
        let raw =
            unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(os_error("cannot open a packet socket"));
        }
        // SAFETY: raw is a new, valid descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut prog: Vec<libc::sock_filter> = filter()
            .into_iter()
            .map(|i| libc::sock_filter {
                code: i.code,
                jt: i.jt,
                jf: i.jf,
                k: i.k,
            })
            .collect();
        let fprog = libc::sock_fprog {
            len: prog.len() as libc::c_ushort,
            filter: prog.as_mut_ptr(),
        };
        // SAFETY: fprog points at `prog`, which outlives the call; the kernel copies it.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&fprog as *const libc::sock_fprog).cast(),
                std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(os_error("cannot attach the packet filter"));
        }
        // SAFETY: sockaddr_ll is plain data; all-zero is a valid value.
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as libc::c_ushort;
        addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        addr.sll_ifindex = index as libc::c_int;
        // SAFETY: addr is a valid sockaddr_ll and the length given is its size.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_ll).cast(),
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(os_error("cannot bind the packet socket"));
        }
        Ok(std::fs::File::from(fd))
    }

    /// Reads packets forever and copies each into the ring. A read error is logged (only its
    /// kind, never packet bytes) and followed by a short pause.
    pub fn run(mut socket: std::fs::File, ring: Arc<Mutex<Ring>>) {
        let mut buf = vec![0u8; MAX_PACKET];
        loop {
            match socket.read(&mut buf) {
                Ok(n) => ring
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    eprintln!("pfarm-helper: capture read failed: {}", e.kind());
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    }

    /// Opens capture on `ifname` and starts the reading thread.
    pub fn start(ifname: &str) -> Capture {
        match open(ifname) {
            Ok(socket) => {
                let capture = Capture::new(State::On);
                let ring = capture.ring.clone();
                std::thread::spawn(move || run(socket, ring));
                capture
            }
            Err(msg) => {
                eprintln!("pfarm-helper: capture on {ifname} is off: {msg}");
                Capture::new(State::Failed)
            }
        }
    }
}

/// Starts capture where it exists (Linux); elsewhere it is reported as failed.
pub fn start(ifname: &str) -> Capture {
    #[cfg(target_os = "linux")]
    {
        linux::start(ifname)
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("pfarm-helper: capture on {ifname} needs Linux");
        Capture::new(State::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small classic BPF interpreter with the kernel's rules: a load past the end of the
    /// packet ends the program with 0 (drop), jumps go forward only, and a scratch memory cell
    /// is read only after it was written (the kernel's checker refuses the program otherwise).
    fn run_filter(prog: &[Insn], pkt: &[u8]) -> u32 {
        use op::*;
        let (mut a, mut x) = (0u32, 0u32);
        let mut mem: [Option<u32>; 16] = [None; 16];
        let mut pc = 0usize;
        let load = |at: u32, size: u16| -> Option<u32> {
            let at = at as usize;
            let n = match size {
                0x00 => 4, // word
                H => 2,
                _ => 1,
            };
            let b = pkt.get(at..at.checked_add(n)?)?;
            Some(b.iter().fold(0u32, |v, b| (v << 8) | u32::from(*b)))
        };
        loop {
            let i = prog[pc];
            pc += 1;
            let class = i.code & 0x07;
            match class {
                LD => {
                    let size = i.code & 0x18;
                    a = match i.code & 0xe0 {
                        ABS => match load(i.k, size) {
                            Some(v) => v,
                            None => return 0,
                        },
                        IND => match load(x.wrapping_add(i.k), size) {
                            Some(v) => v,
                            None => return 0,
                        },
                        IMM => i.k,
                        MEM => mem[i.k as usize].expect("memory read before written"),
                        m => panic!("load mode {m:#x}"),
                    };
                }
                LDX => {
                    x = match i.code & 0xe0 {
                        MSH => match load(i.k, B) {
                            Some(v) => (v & 0x0f) * 4,
                            None => return 0,
                        },
                        IMM => i.k,
                        MEM => mem[i.k as usize].expect("memory read before written"),
                        m => panic!("ldx mode {m:#x}"),
                    };
                }
                ST => mem[i.k as usize] = Some(a),
                STX => mem[i.k as usize] = Some(x),
                ALU => {
                    let v = if i.code & X != 0 { x } else { i.k };
                    a = match i.code & 0xf0 {
                        ADD => a.wrapping_add(v),
                        AND => a & v,
                        RSH => a >> v,
                        o => panic!("alu op {o:#x}"),
                    };
                }
                JMP => {
                    let op = i.code & 0xf0;
                    if op == JA {
                        pc += i.k as usize;
                        continue;
                    }
                    let v = if i.code & X != 0 { x } else { i.k };
                    let taken = match op {
                        JEQ => a == v,
                        JGT => a > v,
                        JGE => a >= v,
                        JSET => a & v != 0,
                        o => panic!("jump op {o:#x}"),
                    };
                    pc += usize::from(if taken { i.jt } else { i.jf });
                }
                RET => return if i.code & 0x18 == 0x10 { a } else { i.k },
                MISC => match i.code & 0xf8 {
                    TAX => x = a,
                    TXA => a = x,
                    m => panic!("misc op {m:#x}"),
                },
                c => panic!("class {c:#x}"),
            }
        }
    }

    // Sample packets (documentation addresses only).

    fn tcp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(&sport.to_be_bytes());
        h.extend_from_slice(&dport.to_be_bytes());
        h.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x80, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        h.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]); // 12 bytes of options
        h.extend_from_slice(payload);
        h
    }

    fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(&sport.to_be_bytes());
        h.extend_from_slice(&dport.to_be_bytes());
        h.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        h.extend_from_slice(&[0, 0]);
        h.extend_from_slice(payload);
        h
    }

    fn v4(proto: u8, l4: &[u8], options: bool) -> Vec<u8> {
        let ihl: u8 = if options { 6 } else { 5 };
        let mut p = vec![0x40 | ihl, 0];
        p.extend_from_slice(&((usize::from(ihl) * 4 + l4.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[
            0, 1, 0x40, 0, 64, proto, 0, 0, 192, 0, 2, 10, 203, 0, 113, 5,
        ]);
        if options {
            p.extend_from_slice(&[1, 1, 1, 0]);
        }
        p.extend_from_slice(l4);
        p
    }

    fn v6(next: u8, l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&(l4.len() as u16).to_be_bytes());
        p.extend_from_slice(&[next, 64]);
        p.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a,
        ]);
        p.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x50,
        ]);
        p.extend_from_slice(l4);
        p
    }

    /// The first bytes of a TLS record holding a ClientHello.
    const HELLO: &[u8] = &[22, 3, 1, 0, 200, 1, 0, 0, 196, 3, 3, 9, 9, 9];
    /// The first bytes of a QUIC v1 long-header Initial.
    const QUIC: &[u8] = &[0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0];
    /// The same in QUIC v2.
    const QUIC2: &[u8] = &[0xd3, 0x6b, 0x33, 0x43, 0xcf, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0];
    const GET: &[u8] = b"GET /index.html HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
    const SSH: &[u8] = b"SSH-2.0-Example_1.0\r\n";

    fn wg(kind: u8, len: usize) -> Vec<u8> {
        let mut p = vec![kind, 0, 0, 0];
        p.resize(len, 0x5a);
        p
    }

    /// An OpenVPN hard reset with this first byte (opcode << 3, key ID 0).
    fn ovpn(first: u8) -> Vec<u8> {
        vec![first, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0]
    }

    fn framed(p: &[u8]) -> Vec<u8> {
        let mut f = (p.len() as u16).to_be_bytes().to_vec();
        f.extend_from_slice(p);
        f
    }

    /// A test random source (xorshift), fixed seed.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.next() as u8).collect()
        }
    }

    #[test]
    fn filter_passes_first_packet_signatures_on_any_port() {
        let prog = filter();
        let mut passing = vec![
            ("v4 tls", v4(6, &tcp(51000, 443, HELLO), false)),
            ("v4 tls, ip options", v4(6, &tcp(51000, 443, HELLO), true)),
            ("v4 tls to 8443", v4(6, &tcp(51000, 8443, HELLO), false)),
            ("v6 tls", v6(6, &tcp(51000, 443, HELLO))),
            ("v6 tls to 993", v6(6, &tcp(51000, 993, HELLO))),
            ("v4 quic", v4(17, &udp(40000, 443, QUIC), false)),
            ("v4 quic, ip options", v4(17, &udp(40000, 443, QUIC), true)),
            ("v4 quic to 4433", v4(17, &udp(40000, 4433, QUIC), false)),
            ("v6 quic", v6(17, &udp(40000, 443, QUIC))),
            ("v6 quic v2 to 8443", v6(17, &udp(40000, 8443, QUIC2))),
            ("v4 ssh server banner", v4(6, &tcp(22, 51000, SSH), false)),
            ("v6 ssh on 2222", v6(6, &tcp(51000, 2222, SSH))),
            (
                "v4 wireguard initiation",
                v4(17, &udp(40000, 51820, &wg(1, 148)), false),
            ),
            (
                "v6 wireguard response on 4500",
                v6(17, &udp(4500, 40000, &wg(2, 92))),
            ),
            (
                "v4 openvpn udp server v2 reset",
                v4(17, &udp(1194, 40000, &ovpn(8 << 3)), false),
            ),
            (
                "v4 openvpn udp client v2 reset on 443",
                v4(17, &udp(40000, 443, &ovpn(7 << 3)), false),
            ),
            (
                "v6 openvpn udp client v3 reset",
                v6(17, &udp(40000, 1194, &ovpn(10 << 3))),
            ),
            (
                "v4 openvpn tcp client v2 reset on 443",
                v4(6, &tcp(51000, 443, &framed(&ovpn(7 << 3))), true),
            ),
            (
                "v6 openvpn tcp server v2 reset",
                v6(6, &tcp(1194, 51000, &framed(&ovpn(8 << 3)))),
            ),
        ];
        for (i, w) in HTTP_WORDS.iter().enumerate() {
            let mut line = w.to_vec();
            line.extend_from_slice(b" / HTTP/1.1\r\n");
            passing.push((
                "v4 http request",
                v4(6, &tcp(51000, 8000 + i as u16, &line), false),
            ));
            passing.push(("v6 http request", v6(6, &tcp(51000, 80, &line))));
        }
        passing.push(("v4 http GET on 80", v4(6, &tcp(51000, 80, GET), false)));
        for (what, p) in &passing {
            assert_eq!(run_filter(&prog, p), ACCEPT, "{what}");
        }

        let mut frag = v4(6, &tcp(51000, 443, HELLO), false);
        frag[6] = 0x00;
        frag[7] = 0x10; // fragment offset 16
        let mut server_hello = HELLO.to_vec();
        server_hello[5] = 2;
        let mut short_header = QUIC.to_vec();
        short_header[0] = 0x43;
        let mut quic_v0 = QUIC.to_vec();
        quic_v0[4] = 0; // version negotiation
        let mut wg_reserved = wg(1, 148);
        wg_reserved[3] = 1;
        let mut ovpn_tcp_long = framed(&ovpn(7 << 3));
        ovpn_tcp_long[1] += 1;
        // An OpenVPN reset in a frame padded past the IP length still matches the IP length.
        let mut padded = v4(6, &tcp(51000, 443, &framed(&ovpn(7 << 3))), false);
        padded.extend_from_slice(&[0; 6]);
        assert_eq!(run_filter(&prog, &padded), ACCEPT, "padded frame");
        let drop = [
            (
                "v4 tcp syn, no payload",
                v4(6, &tcp(51000, 443, &[]), false),
            ),
            (
                "v4 http response",
                v4(6, &tcp(80, 51000, b"HTTP/1.1 200 OK\r\n"), false),
            ),
            (
                "v4 lower-case method",
                v4(6, &tcp(51000, 80, b"get / HTTP/1.1\r\n"), false),
            ),
            (
                "v4 application data",
                v4(6, &tcp(51000, 443, &[23, 3, 3, 0, 9, 1]), false),
            ),
            (
                "v4 server hello type",
                v4(6, &tcp(51000, 443, &server_hello), false),
            ),
            ("v4 later fragment", frag),
            (
                "v4 quic short header",
                v4(17, &udp(40000, 443, &short_header), false),
            ),
            (
                "v4 quic version 0",
                v4(17, &udp(40000, 443, &quic_v0), false),
            ),
            ("v4 dns", v4(17, &udp(40000, 53, &[0x80; 20]), false)),
            ("v4 icmp", v4(1, &[8, 0, 0, 0, 0, 1, 0, 1], false)),
            (
                "v4 wireguard data",
                v4(17, &udp(40000, 51820, &wg(4, 148)), false),
            ),
            (
                "v6 wireguard data",
                v6(17, &udp(40000, 51820, &wg(4, 1200))),
            ),
            (
                "v4 wireguard cookie",
                v4(17, &udp(40000, 51820, &wg(3, 64)), false),
            ),
            (
                "v4 wireguard 147 bytes",
                v4(17, &udp(40000, 51820, &wg(1, 147)), false),
            ),
            (
                "v4 wireguard reserved",
                v4(17, &udp(40000, 51820, &wg_reserved), false),
            ),
            (
                "v6 openvpn data (P_DATA_V2)",
                v6(17, &udp(40000, 1194, &ovpn(9 << 3))),
            ),
            (
                "v6 openvpn key id 1",
                v6(17, &udp(40000, 1194, &ovpn((7 << 3) | 1))),
            ),
            (
                "v6 openvpn short",
                v6(17, &udp(40000, 1194, &ovpn(7 << 3)[..13])),
            ),
            (
                "v4 0x40 short header off 1194",
                v4(17, &udp(40000, 443, &ovpn(8 << 3)), false),
            ),
            (
                "v4 0x50 short header off 1194",
                v4(17, &udp(40000, 443, &ovpn(10 << 3)), false),
            ),
            (
                "v4 openvpn tcp wrong length",
                v4(6, &tcp(51000, 1194, &ovpn_tcp_long), false),
            ),
            (
                "v4 openvpn tcp unframed",
                v4(6, &tcp(51000, 1194, &ovpn(7 << 3)), false),
            ),
            ("v6 hop-by-hop header", v6(0, &tcp(51000, 443, HELLO))),
            ("v6 udp empty", v6(17, &udp(40000, 443, &[]))),
            ("not ip", vec![0x20; 60]),
            ("empty", Vec::new()),
            ("one byte", vec![0x45]),
        ];
        for (what, p) in &drop {
            assert_eq!(run_filter(&prog, p), 0, "{what}");
        }
        // Every truncation of a passing packet either passes whole or is dropped; none panic.
        for (_, p) in &passing {
            for cut in 0..p.len() {
                let r = run_filter(&prog, &p[..cut]);
                assert!(r == 0 || r == ACCEPT);
            }
        }
    }

    #[test]
    fn filter_drops_bulk_data() {
        let prog = filter();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for i in 0..10_000u32 {
            // TCP payload mid-stream: random bytes on random ports, both directions, v4 and v6.
            let len = 1 + (rng.next() % 1400) as usize;
            let payload = rng.bytes(len);
            let (sport, dport) = (rng.next() as u16, rng.next() as u16);
            let p = if i % 2 == 0 {
                v4(6, &tcp(sport, dport, &payload), i % 4 == 0)
            } else {
                v6(6, &tcp(sport, dport, &payload))
            };
            assert_eq!(run_filter(&prog, &p), 0, "tcp payload {i}");
            // WireGuard transport data: type 4, a receiver index, a counter, encrypted data.
            let mut data = vec![4, 0, 0, 0];
            let n = 12 + (rng.next() % 1400) as usize;
            data.extend(rng.bytes(n));
            let p = if i % 2 == 0 {
                v4(17, &udp(51820, 40000, &data), false)
            } else {
                v6(17, &udp(40000, 51820, &data))
            };
            assert_eq!(run_filter(&prog, &p), 0, "wireguard data {i}");
            // QUIC short-header packets (fixed bit set, long-header bit clear) to port 443.
            let n = 20 + (rng.next() % 1300) as usize;
            let mut short = rng.bytes(n);
            short[0] = 0x40 | (short[0] & 0x3f);
            assert_eq!(
                run_filter(&prog, &v4(17, &udp(40000, 443, &short), false)),
                0,
                "quic short header {i}"
            );
        }
    }

    // R3 first payloads, built from the public specs (see pfarm-classify's fixtures).

    /// An IKEv2 IKE_SA_INIT header (RFC 7296 section 3.1) and 8 more bytes.
    fn ike() -> Vec<u8> {
        let mut m = vec![1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&[33, 0x20, 34, 0x08, 0, 0, 0, 0, 0, 0, 0, 36]);
        m.extend_from_slice(&[0, 0, 0, 8, 0, 0, 0, 0]);
        m
    }

    fn behind_marker(m: &[u8]) -> Vec<u8> {
        [&[0u8; 4][..], m].concat()
    }

    /// A STUN Binding request (RFC 8489 section 5) with one 8-byte attribute.
    fn stun() -> Vec<u8> {
        let mut m = vec![0, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42];
        m.extend_from_slice(&[7; 12]);
        m.extend_from_slice(&[0x80, 0x22, 0, 8]);
        m.extend_from_slice(b"example1");
        m
    }

    /// An RTP packet (RFC 3550 section 5.1) with 160 bytes of payload.
    fn rtp(seq: u16, pt: u8) -> Vec<u8> {
        let mut p = vec![0x80, pt];
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0x10, 0, 0xca, 0xfe, 0xf0, 0x0d]);
        p.resize(12 + 160, 0xd5);
        p
    }

    const DHT_PING: &[u8] = b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe";

    /// A uTP SYN (BEP 29), 20 bytes.
    fn utp_syn() -> Vec<u8> {
        let mut m = vec![0x41, 0, 0x12, 0x34, 0, 0, 0x10, 0, 0, 0, 0, 0];
        m.extend_from_slice(&[0, 0x10, 0, 0, 0, 1, 0, 0]);
        m
    }

    fn bt_handshake() -> Vec<u8> {
        let mut m = b"\x13BitTorrent protocol".to_vec();
        m.extend_from_slice(&[0; 8]);
        m.extend_from_slice(&[0xab; 20]);
        m.extend_from_slice(b"-XX0001-example12345");
        m
    }

    /// An RDP connection request (MS-RDPBCGR 2.2.1.1) with a cookie and a negotiation request.
    fn rdp() -> Vec<u8> {
        let mut rest = b"Cookie: mstshash=example\r\n".to_vec();
        rest.extend_from_slice(&[1, 0, 8, 0, 3, 0, 0, 0]);
        let total = 11 + rest.len();
        let mut m = vec![3, 0, 0, total as u8, (total - 5) as u8, 0xe0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&rest);
        m
    }

    /// An SMB2 message (MS-SMB2 2.2.1.2) with `command` behind the 4-byte transport header.
    fn smb2(command: u8, body: &[u8]) -> Vec<u8> {
        let mut h = vec![0xfe, b'S', b'M', b'B', 64, 0, 0, 0, 0, 0, 0, 0, command, 0];
        h.resize(64, 0);
        h.extend_from_slice(body);
        let mut m = vec![0];
        m.extend_from_slice(&(h.len() as u32).to_be_bytes()[1..]);
        m.extend_from_slice(&h);
        m
    }

    fn smb1_negotiate() -> Vec<u8> {
        let mut h = vec![0xff, b'S', b'M', b'B', 0x72];
        h.resize(32, 0);
        h.extend_from_slice(&[0, 12, 0, 2]);
        h.extend_from_slice(b"NT LM 0.12\0");
        let mut m = vec![0, 0, 0, h.len() as u8];
        m.extend_from_slice(&h);
        m
    }

    /// An MQTT CONNECT (MQTT 3.1.1 and 5.0 section 3.1) with the client ID "example".
    fn mqtt(level: u8) -> Vec<u8> {
        let mut v = vec![0, 4, b'M', b'Q', b'T', b'T', level, 2, 0, 60];
        if level == 5 {
            v.push(0);
        }
        v.extend_from_slice(&[0, 7]);
        v.extend_from_slice(b"example");
        let mut m = vec![0x10, v.len() as u8];
        m.extend_from_slice(&v);
        m
    }

    #[test]
    fn filter_passes_the_r3_first_packets() {
        let prog = filter();
        let mut mqtt_long = vec![0x10, 0xc8, 0x01];
        mqtt_long.extend_from_slice(&mqtt(4)[2..]);
        mqtt_long.resize(3 + 200, 0);
        let passing = [
            ("v4 ikev2 on 500", v4(17, &udp(500, 500, &ike()), false)),
            ("v6 ikev2 answer from 500", v6(17, &udp(500, 40000, &ike()))),
            (
                "v4 ikev2 behind the marker on 4500",
                v4(17, &udp(40000, 4500, &behind_marker(&ike())), false),
            ),
            ("v4 stun to 3478", v4(17, &udp(40000, 3478, &stun()), false)),
            ("v6 stun to 19302", v6(17, &udp(40000, 19302, &stun()))),
            (
                "v4 sampled rtp pt 0",
                v4(17, &udp(40000, 40002, &rtp(0x1200, 0)), false),
            ),
            (
                "v6 sampled rtp pt 111",
                v6(17, &udp(40000, 40002, &rtp(0x0000, 111))),
            ),
            ("v4 dht ping", v4(17, &udp(6881, 40000, DHT_PING), false)),
            ("v6 utp syn", v6(17, &udp(40000, 51413, &utp_syn()))),
            (
                "v4 bittorrent handshake",
                v4(6, &tcp(51000, 51413, &bt_handshake()), false),
            ),
            ("v4 rdp, ip options", v4(6, &tcp(51000, 3389, &rdp()), true)),
            ("v6 rdp on 13389", v6(6, &tcp(51000, 13389, &rdp()))),
            (
                "v4 smb2 negotiate",
                v4(6, &tcp(51000, 445, &smb2(0, &[36, 0, 1, 0])), false),
            ),
            (
                "v6 smb1 negotiate",
                v6(6, &tcp(51000, 139, &smb1_negotiate())),
            ),
            ("v4 mqtt 3.1.1", v4(6, &tcp(51000, 1883, &mqtt(4)), false)),
            ("v6 mqtt 5 on 8000", v6(6, &tcp(51000, 8000, &mqtt(5)))),
            (
                "v4 mqtt, 2-byte length",
                v4(6, &tcp(51000, 1883, &mqtt_long), false),
            ),
        ];
        for (what, p) in &passing {
            // BitTorrent handshakes, DHT queries, RDP requests and MQTT CONNECTs are cut in the
            // kernel; the rest pass whole.
            let keep = match *what {
                "v4 bittorrent handshake" => Some(KEEP_BT),
                "v4 dht ping" => Some(KEEP_DHT),
                "v4 rdp, ip options" | "v6 rdp on 13389" => Some(KEEP_RDP),
                "v4 mqtt 3.1.1" | "v6 mqtt 5 on 8000" => Some(KEEP_MQTT_1),
                "v4 mqtt, 2-byte length" => Some(KEEP_MQTT_2),
                _ => None,
            };
            let want = keep.map_or(ACCEPT, |k| payload_at(p) as u32 + k);
            assert_eq!(run_filter(&prog, p), want, "{what}");
            for cut in 0..p.len() {
                let r = run_filter(&prog, &p[..cut]);
                assert!(r == 0 || r == want, "{what} cut at {cut}");
            }
        }

        let mut ikev1 = ike();
        ikev1[17] = 0x10;
        let mut esp = vec![0, 0, 0x12, 0x34, 0, 0, 0, 1];
        esp.extend_from_slice(&[0x5a; 100]);
        let mut rtcp = rtp(0, 0);
        rtcp[1] = 200; // a sender report, with the marker bit read as part of the type
        let mut stun_top = stun();
        stun_top[0] = 0x40;
        let mut utp_late = utp_syn();
        utp_late[11] = 1; // a timestamp difference: not the first packet
        let mut utp_data = utp_syn();
        utp_data[0] = 0x01;
        let mut rdp_data = vec![3, 0, 0, 7, 2, 0xf0, 0x80];
        rdp_data.extend_from_slice(&[0x5a; 300]);
        rdp_data[3] = 7 + 44; // a length that does not end the packet
        let mut piece = vec![0, 0, 0x40, 9, 7, 0, 0, 0, 1, 0, 0, 0x40, 0];
        piece.extend_from_slice(&[0x5a; 1200]);
        let mut smb_read_resp = smb2(8, &[17, 0, 0x50, 0, 0, 0x10, 0, 0]);
        smb_read_resp.extend_from_slice(&[0x5a; 1000]);
        let mut publish = vec![0x30, 0x7f, 0, 5];
        publish.extend_from_slice(b"topic");
        publish.resize(0x81, 0x5a);
        let drop = [
            ("v4 ikev1 on 500", v4(17, &udp(500, 500, &ikev1), false)),
            ("v4 esp in udp 4500", v4(17, &udp(4500, 4500, &esp), false)),
            ("v4 nat keepalive", v4(17, &udp(4500, 4500, &[0xff]), false)),
            (
                "v4 marker, then not ike",
                v4(17, &udp(40000, 4500, &behind_marker(&[0x5a; 40])), false),
            ),
            ("v4 esp", v4(50, &esp, false)),
            ("v6 esp", v6(50, &esp)),
            (
                "v4 unsampled rtp",
                v4(17, &udp(40000, 40002, &rtp(0x1201, 0)), false),
            ),
            (
                "v4 rtp, unassigned type",
                v4(17, &udp(40000, 40002, &rtp(0x1200, 50)), false),
            ),
            ("v4 rtcp", v4(17, &udp(40000, 40003, &rtcp), false)),
            (
                "v4 stun, top bits",
                v4(17, &udp(40000, 3478, &stun_top), false),
            ),
            (
                "v4 stun, short",
                v4(17, &udp(40000, 3478, &stun()[..19]), false),
            ),
            (
                "v4 utp, not first",
                v4(17, &udp(40000, 51413, &utp_late), false),
            ),
            ("v4 utp data", v4(17, &udp(40000, 51413, &utp_data), false)),
            (
                "v4 bittorrent piece",
                v4(6, &tcp(51413, 51000, &piece), false),
            ),
            ("v4 rdp data", v4(6, &tcp(3389, 51000, &rdp_data), false)),
            (
                "v4 smb2 read request",
                v4(6, &tcp(51000, 445, &smb2(8, &[49, 0])), false),
            ),
            (
                "v4 smb2 read response",
                v4(6, &tcp(445, 51000, &smb_read_resp), false),
            ),
            (
                "v4 smb2 session setup",
                v4(6, &tcp(51000, 445, &smb2(1, &[25, 0])), false),
            ),
            ("v4 mqtt publish", v4(6, &tcp(1883, 51000, &publish), false)),
            // Design PF-2 D1: a port already names these; they are not captured.
            (
                "v4 mdns",
                v4(
                    17,
                    &udp(
                        5353,
                        5353,
                        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 1],
                    ),
                    false,
                ),
            ),
            (
                "v4 ssdp",
                v4(17, &udp(40000, 1900, b"M-SEARCH * HTTP/1.1\r\n\r\n"), false),
            ),
            (
                "v4 dhcp",
                v4(
                    17,
                    &udp(68, 67, &{
                        let mut m = vec![1, 1, 6, 0];
                        m.resize(236, 0);
                        m.extend_from_slice(&[99, 130, 83, 99, 53, 1, 1, 255]);
                        m
                    }),
                    false,
                ),
            ),
        ];
        for (what, p) in &drop {
            assert_eq!(run_filter(&prog, p), 0, "{what}");
        }
    }

    #[test]
    fn filter_drops_media_pieces_and_smb_reads_after_the_first_packets() {
        let prog = filter();
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        // One RTP stream of 10000 packets from a random sequence number: one in 256 passes,
        // so two headers of the stream reach the classifier within seconds, and the rest of
        // the media stays in the kernel.
        let start = rng.next() as u16;
        let mut passed = 0;
        for i in 0..10_000u16 {
            let seq = start.wrapping_add(i);
            let p = v4(17, &udp(40000, 40002, &rtp(seq, 111)), false);
            let r = run_filter(&prog, &p);
            assert_eq!(r == ACCEPT, seq & 0xff == 0, "seq {seq}");
            passed += usize::from(r == ACCEPT);
        }
        assert!((39..=40).contains(&passed), "{passed}");
        for i in 0..2_000u32 {
            // BitTorrent piece messages and the TCP segments after them.
            let n = 1 + (rng.next() % 1400) as usize;
            let mut piece = vec![0, 0, 0x40, 9, 7];
            piece.extend(rng.bytes(n));
            let p = v4(6, &tcp(51413, 51000, &piece), i % 2 == 0);
            assert_eq!(run_filter(&prog, &p), 0, "piece {i}");
            let p = v6(6, &tcp(51000, 51413, &rng.bytes(n)));
            assert_eq!(run_filter(&prog, &p), 0, "piece data {i}");
            // uTP data packets (type 0) carrying pieces.
            let mut data = vec![0x01, 0];
            data.extend(rng.bytes(18 + n));
            assert_eq!(
                run_filter(&prog, &v4(17, &udp(51413, 40000, &data), false)),
                0
            );
            // SMB2 READ responses and their following segments.
            let mut resp = smb2(8, &[17, 0, 0x50, 0]);
            resp.extend(rng.bytes(n));
            assert_eq!(run_filter(&prog, &v4(6, &tcp(445, 51000, &resp), false)), 0);
            assert_eq!(
                run_filter(&prog, &v6(6, &tcp(445, 51000, &rng.bytes(n)))),
                0
            );
        }
    }

    #[test]
    fn filter_drops_bulk_udp() {
        let prog = filter();
        let mut rng = Rng(0x5851_f42d_4c95_7f2d);
        let runs = 20_000;
        let mut passed = 0;
        for i in 0..runs {
            let n = 1 + (rng.next() % 1400) as usize;
            let payload = rng.bytes(n);
            let port = |r: &mut Rng| loop {
                let p = r.next() as u16;
                if ![500, 4500, 1194].contains(&p) {
                    return p;
                }
            };
            let (sport, dport) = (port(&mut rng), port(&mut rng));
            let p = if i % 2 == 0 {
                v4(17, &udp(sport, dport, &payload), false)
            } else {
                v6(17, &udp(sport, dport, &payload))
            };
            if run_filter(&prog, &p) == ACCEPT {
                // Only the sampled RTP shape lets random bytes through.
                let pt = payload[1] & 0x7f;
                assert!(
                    payload.len() >= 12
                        && payload[0] & 0xc0 == 0x80
                        && payload[3] == 0
                        && (pt <= 34 || pt >= 96),
                    "{i}: {payload:02x?}"
                );
                passed += 1;
            }
        }
        // About 1 in 2000 (a quarter of first bytes, 1 in 256 sequence numbers, half the types).
        assert!(passed * 1000 <= runs, "{passed} of {runs}");
    }

    #[test]
    fn filter_passes_openvpn_resets_only_on_1194_or_in_the_plain_layout() {
        let prog = filter();
        let mut rng = Rng(0x1405_7b7e_f767_814f);
        for i in 0..10_000u32 {
            // Random payloads that start like an OpenVPN reset, on ports other than 1194.
            let n = 14 + (rng.next() % 1000) as usize;
            let mut payload = rng.bytes(n);
            payload[0] = [0x08, 0x10, 0x38, 0x40, 0x50][i as usize % 5];
            let (sport, dport) = (40000 + (i % 1000) as u16, 443);
            let p = v4(17, &udp(sport, dport, &payload), false);
            assert_eq!(run_filter(&prog, &p), 0, "{i}: {:#x}", payload[0]);
        }
        // A client v1 reset off 1194; a client v2 reset with tls-auth (an HMAC after the session
        // ID) off 1194; both on 1194 pass.
        let v1 = ovpn(1 << 3);
        let mut tls_auth = vec![0x38, 1, 2, 3, 4, 5, 6, 7, 8];
        tls_auth.extend_from_slice(&[0x77; 20]); // HMAC
        tls_auth.extend_from_slice(&[0, 0, 0, 1, 0x60, 0, 0, 0, 0, 0, 0, 0, 0]);
        for m in [&v1, &tls_auth] {
            assert_eq!(run_filter(&prog, &v4(17, &udp(40000, 443, m), false)), 0);
            assert_eq!(
                run_filter(&prog, &v4(17, &udp(40000, 1194, m), false)),
                ACCEPT
            );
            assert_eq!(run_filter(&prog, &v6(17, &udp(1194, 40000, m))), ACCEPT);
        }
    }

    #[test]
    fn filter_program_is_valid_classic_bpf() {
        let prog = filter();
        assert!(prog.len() <= 4096);
        let last = prog.len() - 1;
        for (i, insn) in prog.iter().enumerate() {
            if insn.code & 0x07 == op::JMP {
                let far = if insn.code & 0xf0 == op::JA {
                    insn.k as usize
                } else {
                    usize::from(insn.jt.max(insn.jf))
                };
                assert!(i + 1 + far <= last, "jump out of the program at {i}");
            }
        }
        assert_eq!(prog[last].code & 0x07, op::RET);
    }

    /// Where the TCP or UDP payload of a sample packet starts.
    fn payload_at(p: &[u8]) -> usize {
        let (l4, proto) = if p[0] >> 4 == 4 {
            (usize::from(p[0] & 0x0f) * 4, p[9])
        } else {
            (40, p[6])
        };
        if proto == 17 {
            l4 + 8
        } else {
            l4 + usize::from(p[l4 + 12] >> 4) * 4
        }
    }

    /// Packet `i` of distinct flows (one per `i`): an IPv4 UDP packet of `len` bytes.
    fn flow_packet(i: u32, len: usize) -> Vec<u8> {
        let mut p = v4(17, &udp(i as u16, 443, &[]), false);
        p[18] = (i >> 16) as u8; // destination 203.0.<i >> 16>.5
        p.resize(len.max(28), 0x5a);
        p
    }

    #[test]
    fn ring_keeps_2048_packets_of_1500_bytes_and_counts_drops() {
        let mut ring = Ring::default();
        for i in 0..2100u32 {
            ring.push(&flow_packet(i, 28));
        }
        ring.push(&flow_packet(5000, 4000));
        let (packets, dropped, evicted) = ring.take();
        assert_eq!(packets.len(), MAX_PACKETS);
        assert_eq!((dropped, evicted), (2101 - 2048, 0));
        // The oldest went first.
        assert_eq!(packets[0], flow_packet(53, 28));
        assert_eq!(packets[MAX_PACKETS - 1].len(), MAX_PACKET);
        // Memory stays bounded: at most 2048 x 1500 bytes of packets, however many arrive.
        assert!(packets.iter().map(Vec::len).sum::<usize>() <= MAX_PACKETS * MAX_PACKET);
        // Taking empties the ring and resets the counts.
        assert_eq!(ring.take(), (Vec::new(), 0, 0));
        assert_eq!(MAX_PACKETS, 2048);
        assert_eq!(MAX_PACKET, 1500);
    }

    #[test]
    fn answer_lists_packets_since_the_last_answer() {
        let c = Capture::new(State::On);
        assert_eq!(
            c.answer(),
            b"handshakes capture=on packets=0 dropped=0 evicted=0\n"
        );
        {
            let mut ring = c.ring.lock().unwrap();
            ring.push(&[0x45, 0x00, 0xff]);
            // Bytes are copied as they are, never read: even text-like bytes stay hex.
            ring.push(b"error: \n");
        }
        assert_eq!(
            String::from_utf8(c.answer()).unwrap(),
            "handshakes capture=on packets=2 dropped=0 evicted=0\n4500ff\n6572726f723a200a\n"
        );
        assert_eq!(
            c.answer(),
            b"handshakes capture=on packets=0 dropped=0 evicted=0\n"
        );
        // A full ring: the answer stays well under the 8 MiB limit and reports the drops.
        for i in 0..MAX_PACKETS as u32 + 3 {
            c.ring.lock().unwrap().push(&flow_packet(i, 2000));
        }
        let out = c.answer();
        assert!(out.len() < crate::MAX_ANSWER);
        assert!(out.starts_with(b"handshakes capture=on packets=2048 dropped=3 evicted=0\n"));
        assert_eq!(out.iter().filter(|b| **b == b'\n').count(), 2049);
    }

    #[test]
    fn the_largest_answer_fits_under_max_answer() {
        // The largest answer: the longest header (every count at its widest) and a full ring of
        // packets cut to MAX_PACKET bytes, each as hex plus a newline.
        let header = format!(
            "handshakes capture=failed packets={MAX_PACKETS} dropped={} evicted={}\n",
            u64::MAX,
            u64::MAX
        );
        let largest = header.len() + MAX_PACKETS * (2 * MAX_PACKET + 1);
        assert_eq!(largest, header.len() + 6_146_048);
        assert!(largest < crate::MAX_ANSWER, "{largest}");
        // About 2.2 MiB of headroom.
        assert!(crate::MAX_ANSWER - largest > 2 * 1024 * 1024);
        // And a real full ring of oversized packets comes out at exactly that size (with its
        // own, shorter header).
        let c = Capture::new(State::On);
        for i in 0..MAX_PACKETS as u32 {
            c.ring.lock().unwrap().push(&flow_packet(i, 9000));
        }
        let out = c.answer();
        let own = "handshakes capture=on packets=2048 dropped=0 evicted=0\n".len();
        assert_eq!(out.len(), own + MAX_PACKETS * (2 * MAX_PACKET + 1));
    }

    #[test]
    fn capture_off_answers_an_empty_list() {
        let c = Capture::new(State::Off);
        assert_eq!(
            c.answer(),
            b"handshakes capture=off packets=0 dropped=0 evicted=0\n"
        );
        assert_eq!(
            Capture::new(State::Failed).answer(),
            b"handshakes capture=failed packets=0 dropped=0 evicted=0\n"
        );
    }

    /// What the kernel hands the helper for `p`: nothing, or its first bytes up to the
    /// filter's accept length.
    fn through_kernel(prog: &[Insn], p: &[u8]) -> Option<Vec<u8>> {
        match run_filter(prog, p) as usize {
            0 => None,
            n => Some(p[..n.min(p.len())].to_vec()),
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// An MQTT 3.1.1 CONNECT with a client ID, a user name and a password.
    fn mqtt_with_password() -> Vec<u8> {
        let mut v = vec![0, 4, b'M', b'Q', b'T', b'T', 4, 0xc2, 0, 60];
        for field in [&b"example-client"[..], b"example-user", b"example-password"] {
            v.extend_from_slice(&(field.len() as u16).to_be_bytes());
            v.extend_from_slice(field);
        }
        let mut m = vec![0x10, v.len() as u8];
        m.extend_from_slice(&v);
        m
    }

    /// A sample: what, the packet, the payload bytes kept, bytes that must not be kept.
    type Case<'a> = (&'a str, Vec<u8>, &'a [u8], &'a [&'a [u8]]);

    const HTTP_WITH_SECRETS: &[u8] = b"GET /index.html HTTP/1.1\r\nHost: www.example.com\r\n\
        Cookie: session=example-session\r\n\
        Authorization: Basic ZXhhbXBsZS11c2VyOmV4YW1wbGUtcGFzc3dvcmQ=\r\n\r\n";

    #[test]
    fn cleartext_secrets_never_reach_the_ring_or_the_answer() {
        let prog = filter();
        let get_peers = b"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz123456e\
            1:q9:get_peers1:t2:aa1:y1:qe";
        let (mq, rd) = (mqtt_with_password(), rdp());
        let cases: [Case; 8] = [
            (
                "v4 http",
                v4(6, &tcp(51000, 80, HTTP_WITH_SECRETS), false),
                b"GET /index.html HTTP/1.1\r\n",
                &[
                    b"Cookie",
                    b"example-session",
                    b"Authorization",
                    b"ZXhhbXBsZ",
                    b"Host",
                ],
            ),
            (
                "v6 http",
                v6(6, &tcp(51000, 8080, HTTP_WITH_SECRETS)),
                b"GET /index.html HTTP/1.1\r\n",
                &[b"Cookie", b"Authorization"],
            ),
            (
                "v4 mqtt",
                v4(6, &tcp(51000, 1883, &mqtt_with_password()), true),
                &mq[..10],
                &[b"example-client", b"example-user", b"example-password"],
            ),
            (
                "v6 mqtt",
                v6(6, &tcp(51000, 1883, &mqtt_with_password())),
                &mq[..10],
                &[b"example"],
            ),
            (
                "v4 rdp",
                v4(6, &tcp(51000, 3389, &rdp()), false),
                &rd[..11],
                &[b"Cookie", b"mstshash", b"example"],
            ),
            (
                "v4 bittorrent",
                v4(6, &tcp(51000, 51413, &bt_handshake()), false),
                b"\x13BitTorrent protocol",
                &[&[0xab; 20], b"example12345"],
            ),
            (
                "v4 dht get_peers",
                v4(17, &udp(40000, 6881, get_peers), false),
                b"d1:ad2:id20:",
                &[b"abcdefghij", b"info_hash", b"mnopqrstuvwxyz"],
            ),
            (
                "v6 dht ping",
                v6(17, &udp(40000, 6881, DHT_PING)),
                b"d1:ad2:id20:",
                &[b"abcdefghij0123456789"],
            ),
        ];
        let c = Capture::new(State::On);
        for (what, p, kept, secrets) in &cases {
            let seen = through_kernel(&prog, p).unwrap_or_else(|| panic!("{what} dropped"));
            c.ring.lock().unwrap().push(&seen);
            let ring = c.ring.lock().unwrap();
            let held = ring.packets.back().unwrap();
            // Exactly the headers and the kept bytes of the payload.
            assert_eq!(&held[payload_at(p)..], *kept, "{what}");
            for s in *secrets {
                assert!(!held.windows(s.len()).any(|w| w == *s), "{what}");
            }
        }
        let out = String::from_utf8(c.answer()).unwrap();
        assert!(out.starts_with("handshakes capture=on packets=8 dropped=0 evicted=0\n"));
        for (what, _, _, secrets) in &cases {
            for s in *secrets {
                assert!(!out.contains(&hex(s)), "{what}");
            }
        }
        for s in [&b"Cookie"[..], b"Authorization", b"example-password"] {
            assert!(!out.contains(&hex(s)));
        }
        // TLS ClientHellos and QUIC Initials stay whole.
        for p in [
            v4(6, &tcp(51000, 443, HELLO), false),
            v6(17, &udp(40000, 443, QUIC)),
        ] {
            assert_eq!(through_kernel(&prog, &p), Some(p.clone()));
            assert_eq!(trim(&p), &p[..]);
        }
    }

    #[test]
    fn trim_cuts_only_http_requests_after_the_request_line() {
        let req = v4(6, &tcp(51000, 80, HTTP_WITH_SECRETS), true);
        let at = payload_at(&req);
        assert_eq!(&trim(&req)[at..], b"GET /index.html HTTP/1.1\r\n");
        assert_eq!(&trim(&req)[..at], &req[..at]);
        // A bare LF ends the line too; a line that fills the packet is kept whole.
        let lf = v6(6, &tcp(51000, 80, b"POST /a HTTP/1.1\nCookie: x=1\n\n"));
        assert_eq!(&trim(&lf)[payload_at(&lf)..], b"POST /a HTTP/1.1\n");
        let mut long = b"GET /".to_vec();
        long.resize(1300, b'a');
        let long = v4(6, &tcp(51000, 80, &long), false);
        assert_eq!(trim(&long), &long[..]);
        // Anything else comes back unchanged: SSH, a response, UDP, other text, short packets.
        for p in [
            v4(
                6,
                &tcp(22, 51000, b"SSH-2.0-Example_1.0\r\nmore\r\n"),
                false,
            ),
            v4(
                6,
                &tcp(80, 51000, b"HTTP/1.1 200 OK\r\nSet-Cookie: a\r\n"),
                false,
            ),
            v4(
                17,
                &udp(40000, 80, b"GET / HTTP/1.1\r\nCookie: a\r\n"),
                false,
            ),
            v4(6, &tcp(51000, 80, b"GE"), false),
            vec![0x45, 0, 0],
            Vec::new(),
        ] {
            assert_eq!(trim(&p), &p[..]);
        }
        // Each cut of a request either keeps the whole cut or ends at its first LF.
        for cut in 0..req.len() {
            let t = trim(&req[..cut]);
            assert!(t == &req[..cut] || t == &req[..at + 26], "{cut}");
        }
    }

    #[test]
    fn one_flow_cannot_push_other_flows_out_of_the_ring() {
        let prog = filter();
        let mut ring = Ring::default();
        // A LAN host floods with 10000 matching ClientHellos on one flow (both directions).
        let flood = v4(6, &tcp(51000, 443, HELLO), false);
        let mut back = v4(6, &tcp(443, 51000, HELLO), false);
        back[12..16].copy_from_slice(&[203, 0, 113, 5]);
        back[16..20].copy_from_slice(&[192, 0, 2, 10]);
        for i in 0..10_000 {
            let p = if i % 2 == 0 { &flood } else { &back };
            ring.push(&through_kernel(&prog, p).unwrap());
        }
        // Another flow's ClientHello still gets in.
        let other = v6(6, &tcp(50000, 443, HELLO));
        ring.push(&through_kernel(&prog, &other).unwrap());
        let (packets, dropped, evicted) = ring.take();
        assert_eq!(packets.len(), usize::from(MAX_PER_FLOW) + 1);
        assert_eq!(packets.last(), Some(&other));
        assert_eq!((dropped, evicted), (0, 10_000 - u64::from(MAX_PER_FLOW)));
        // The next answer starts a new count for every flow.
        ring.push(&flood);
        assert_eq!(ring.take().0, vec![flood.clone()]);
        // The flow table is bounded: past MAX_FLOWS flows, new flows are not kept (and counted).
        for i in 0..(MAX_FLOWS + 100) as u32 {
            ring.push(&flow_packet(i, 28));
        }
        assert_eq!(ring.per_flow.len(), MAX_FLOWS);
        let (packets, dropped, evicted) = ring.take();
        assert_eq!(packets.len(), MAX_PACKETS);
        assert_eq!(dropped, (MAX_FLOWS - MAX_PACKETS) as u64);
        assert_eq!(evicted, 100);
        assert!(ring.per_flow.is_empty());
        assert_eq!(MAX_PER_FLOW, 4);
        let answer = Capture::new(State::On);
        for _ in 0..10 {
            answer.ring.lock().unwrap().push(&flood);
        }
        assert!(answer
            .answer()
            .starts_with(b"handshakes capture=on packets=4 dropped=0 evicted=6\n"));
    }

    #[test]
    fn flow_keys_come_from_fixed_offsets_in_either_direction() {
        let a = v4(17, &udp(40000, 443, QUIC), false);
        let mut b = v4(17, &udp(443, 40000, QUIC), false);
        b[12..16].copy_from_slice(&[203, 0, 113, 5]);
        b[16..20].copy_from_slice(&[192, 0, 2, 10]);
        assert_eq!(flow_key(&a), flow_key(&b));
        // IP options move the ports; a different port, protocol or family is another flow.
        let opts = v4(17, &udp(40000, 443, QUIC), true);
        assert_eq!(flow_key(&a), flow_key(&opts));
        assert_ne!(
            flow_key(&a),
            flow_key(&v4(17, &udp(40001, 443, QUIC), false))
        );
        assert_ne!(
            flow_key(&a),
            flow_key(&v4(6, &tcp(40000, 443, HELLO), false))
        );
        assert_ne!(flow_key(&a), flow_key(&v6(17, &udp(40000, 443, QUIC))));
        // Too short for the ports: the shared all-zero key.
        assert_eq!(flow_key(&a[..21]), [0; 37]);
        assert_eq!(flow_key(&[]), [0; 37]);
    }

    #[test]
    fn interface_names() {
        for ok in ["eth0", "br-lan", "lan.10", "wlan_1", "a23456789012345"] {
            assert!(valid_if_name(ok), "{ok}");
        }
        for bad in [
            "",
            "a234567890123456",
            "eth0 ",
            "../x",
            "eth0;id",
            "e\u{e9}",
        ] {
            assert!(!valid_if_name(bad), "{bad:?}");
        }
    }
}
