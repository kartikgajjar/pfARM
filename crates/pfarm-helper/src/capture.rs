//! Handshake capture: a packet socket on one interface with a classic BPF filter, so the kernel
//! passes only TLS and QUIC handshake-like packets to port 443, and a bounded ring of their
//! bytes. The helper never parses or logs packet contents: it copies bytes into the ring and
//! hands them, hex-encoded, to pfarm, which parses them unprivileged (crate pfarm-classify).
//!
//! The socket, the filter attach and the reading thread exist on Linux only; the filter
//! program, the ring and the answer are plain data and are tested on any system.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

/// Most packets held between two answers; when full, the oldest is dropped (and counted).
pub const MAX_PACKETS: usize = 512;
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

/// Captured packets since the last answer, oldest first.
#[derive(Debug, Default)]
pub struct Ring {
    packets: VecDeque<Vec<u8>>,
    dropped: u64,
}

impl Ring {
    /// Keeps the first `MAX_PACKET` bytes of `packet`; drops the oldest when full.
    pub fn push(&mut self, packet: &[u8]) {
        if self.packets.len() >= MAX_PACKETS {
            self.packets.pop_front();
            self.dropped += 1;
        }
        self.packets
            .push_back(packet[..packet.len().min(MAX_PACKET)].to_vec());
    }

    /// Everything held and the count dropped, and starts again empty.
    pub fn take(&mut self) -> (Vec<Vec<u8>>, u64) {
        let dropped = std::mem::take(&mut self.dropped);
        (std::mem::take(&mut self.packets).into(), dropped)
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
    /// handshakes capture=on packets=2 dropped=0
    /// 4500...
    /// 6000...
    /// ```
    ///
    /// `capture` is `on`, `off` (no `--capture-if`: never any packets) or `failed`; `dropped`
    /// counts packets pushed out of the full ring since the last answer.
    pub fn answer(&self) -> Vec<u8> {
        let (packets, dropped) = self
            .ring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let mut out = format!(
            "handshakes capture={} packets={} dropped={dropped}\n",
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
    pub const ALU: u16 = 0x04;
    pub const JMP: u16 = 0x05;
    pub const RET: u16 = 0x06;
    pub const MISC: u16 = 0x07;
    pub const H: u16 = 0x08;
    pub const B: u16 = 0x10;
    pub const ABS: u16 = 0x20;
    pub const IND: u16 = 0x40;
    pub const MSH: u16 = 0xa0;
    pub const ADD: u16 = 0x00;
    pub const AND: u16 = 0x50;
    pub const RSH: u16 = 0x70;
    pub const JA: u16 = 0x00;
    pub const JEQ: u16 = 0x10;
    pub const JSET: u16 = 0x40;
    pub const K: u16 = 0x00;
    pub const X: u16 = 0x08;
    pub const TAX: u16 = 0x00;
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

/// Bytes the filter keeps of a packet it passes.
const ACCEPT: u32 = MAX_PACKET as u32;

/// The kernel filter, for a packet socket of type SOCK_DGRAM (the packet starts at the IP
/// header). It passes:
/// - TCP to port 443 whose payload starts with a TLS handshake record (type 22, version 3.x)
///   holding a ClientHello (handshake type 1);
/// - UDP to port 443 whose payload starts with a QUIC long header (first bit set);
///
/// over IPv4 (first fragments only) and IPv6 (TCP or UDP right after the fixed header).
/// Everything else, and any packet too short for a load, is dropped in the kernel.
pub fn filter() -> Vec<Insn> {
    use op::*;
    use Line::{Ja, I, J, L};
    let src = [
        // IP version from the first nibble.
        I(LD | B | ABS, 0),
        I(ALU | RSH | K, 4),
        J(JMP | JEQ | K, 4, "v4", ""),
        J(JMP | JEQ | K, 6, "v6", "drop"),
        L("v4"),
        I(LD | H | ABS, 6),
        J(JMP | JSET | K, 0x1fff, "drop", ""), // a later fragment
        I(LD | B | ABS, 9),
        J(JMP | JEQ | K, 6, "v4tcp", ""),
        J(JMP | JEQ | K, 17, "v4udp", "drop"),
        L("v4tcp"),
        I(LDX | B | MSH, 0), // X = IPv4 header length
        I(LD | H | IND, 2),
        J(JMP | JEQ | K, 443, "", "drop"),
        I(LD | B | IND, 12),
        I(ALU | AND | K, 0xf0),
        I(ALU | RSH | K, 2), // A = TCP header length
        I(ALU | ADD | X, 0),
        I(MISC | TAX, 0), // X = start of the TCP payload
        Ja("tls"),
        L("v4udp"),
        I(LDX | B | MSH, 0),
        I(LD | H | IND, 2),
        J(JMP | JEQ | K, 443, "", "drop"),
        I(LD | B | IND, 8),
        J(JMP | JSET | K, 0x80, "accept", "drop"),
        L("v6"),
        I(LD | B | ABS, 6),
        J(JMP | JEQ | K, 6, "v6tcp", ""),
        J(JMP | JEQ | K, 17, "v6udp", "drop"),
        L("v6tcp"),
        I(LD | H | ABS, 42),
        J(JMP | JEQ | K, 443, "", "drop"),
        I(LD | B | ABS, 52),
        I(ALU | AND | K, 0xf0),
        I(ALU | RSH | K, 2),
        I(ALU | ADD | K, 40),
        I(MISC | TAX, 0),
        Ja("tls"),
        L("v6udp"),
        I(LD | H | ABS, 42),
        J(JMP | JEQ | K, 443, "", "drop"),
        I(LD | B | ABS, 48),
        J(JMP | JSET | K, 0x80, "accept", "drop"),
        L("tls"),
        I(LD | B | IND, 0),
        J(JMP | JEQ | K, 22, "", "drop"), // handshake record
        I(LD | B | IND, 1),
        J(JMP | JEQ | K, 3, "", "drop"), // version 3.x
        I(LD | B | IND, 5),
        J(JMP | JEQ | K, 1, "accept", "drop"), // ClientHello
        L("accept"),
        I(RET | K, ACCEPT),
        L("drop"),
        I(RET | K, 0),
    ];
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
    /// packet ends the program with 0 (drop), jumps go forward only.
    fn run_filter(prog: &[Insn], pkt: &[u8]) -> u32 {
        use op::*;
        let (mut a, mut x) = (0u32, 0u32);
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
                        0x00 => i.k, // IMM
                        m => panic!("load mode {m:#x}"),
                    };
                }
                LDX => {
                    x = match i.code & 0xe0 {
                        MSH => match load(i.k, B) {
                            Some(v) => (v & 0x0f) * 4,
                            None => return 0,
                        },
                        0x00 => i.k,
                        m => panic!("ldx mode {m:#x}"),
                    };
                }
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
                    let taken = match op {
                        JEQ => a == i.k,
                        JSET => a & i.k != 0,
                        o => panic!("jump op {o:#x}"),
                    };
                    pc += usize::from(if taken { i.jt } else { i.jf });
                }
                RET => return if i.code & 0x18 == 0x10 { a } else { i.k },
                MISC => {
                    assert_eq!(i.code & 0xf8, TAX);
                    x = a;
                }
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

    #[test]
    fn filter_passes_only_handshakes_to_port_443() {
        let prog = filter();
        let pass = [
            ("v4 tls", v4(6, &tcp(51000, 443, HELLO), false)),
            ("v4 tls, ip options", v4(6, &tcp(51000, 443, HELLO), true)),
            ("v6 tls", v6(6, &tcp(51000, 443, HELLO))),
            ("v4 quic", v4(17, &udp(40000, 443, QUIC), false)),
            ("v4 quic, ip options", v4(17, &udp(40000, 443, QUIC), true)),
            ("v6 quic", v6(17, &udp(40000, 443, QUIC))),
        ];
        for (what, p) in &pass {
            assert_eq!(run_filter(&prog, p), ACCEPT, "{what}");
        }
        let mut frag = v4(6, &tcp(51000, 443, HELLO), false);
        frag[6] = 0x00;
        frag[7] = 0x10; // fragment offset 16
        let mut server_hello = HELLO.to_vec();
        server_hello[5] = 2;
        let mut short_header = QUIC.to_vec();
        short_header[0] = 0x43;
        let drop = [
            (
                "v4 tls to port 8443",
                v4(6, &tcp(51000, 8443, HELLO), false),
            ),
            (
                "v4 tls from port 443",
                v4(6, &tcp(443, 51000, HELLO), false),
            ),
            (
                "v4 tcp syn, no payload",
                v4(6, &tcp(51000, 443, &[]), false),
            ),
            (
                "v4 http",
                v4(6, &tcp(51000, 443, b"GET / HTTP/1.1\r\n"), false),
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
            ("v4 quic to 4433", v4(17, &udp(40000, 4433, QUIC), false)),
            ("v4 dns", v4(17, &udp(40000, 53, &[0x80; 20]), false)),
            ("v4 icmp", v4(1, &[8, 0, 0, 0, 0, 1, 0, 1], false)),
            ("v6 tls to 80", v6(6, &tcp(51000, 80, HELLO))),
            (
                "v6 quic short header",
                v6(17, &udp(40000, 443, &short_header)),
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
        for (_, p) in &pass {
            for cut in 0..p.len() {
                let r = run_filter(&prog, &p[..cut]);
                assert!(r == 0 || r == ACCEPT);
            }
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

    #[test]
    fn ring_keeps_512_packets_of_1500_bytes_and_counts_drops() {
        let mut ring = Ring::default();
        for i in 0..600u32 {
            ring.push(&i.to_be_bytes());
        }
        ring.push(&[7u8; 4000]);
        let (packets, dropped) = ring.take();
        assert_eq!(packets.len(), MAX_PACKETS);
        assert_eq!(dropped, 601 - 512);
        // The oldest went first.
        assert_eq!(packets[0], 89u32.to_be_bytes());
        assert_eq!(packets[MAX_PACKETS - 1].len(), MAX_PACKET);
        // Taking empties the ring and resets the count.
        assert_eq!(ring.take(), (Vec::new(), 0));
        assert_eq!(MAX_PACKETS, 512);
        assert_eq!(MAX_PACKET, 1500);
    }

    #[test]
    fn answer_lists_packets_since_the_last_answer() {
        let c = Capture::new(State::On);
        assert_eq!(c.answer(), b"handshakes capture=on packets=0 dropped=0\n");
        {
            let mut ring = c.ring.lock().unwrap();
            ring.push(&[0x45, 0x00, 0xff]);
            // Bytes are copied as they are, never read: even text-like bytes stay hex.
            ring.push(b"error: \n");
        }
        assert_eq!(
            String::from_utf8(c.answer()).unwrap(),
            "handshakes capture=on packets=2 dropped=0\n4500ff\n6572726f723a200a\n"
        );
        assert_eq!(c.answer(), b"handshakes capture=on packets=0 dropped=0\n");
        // A full ring: the answer stays well under the 8 MiB limit and reports the drops.
        for _ in 0..MAX_PACKETS + 3 {
            c.ring.lock().unwrap().push(&[0xab; 2000]);
        }
        let out = c.answer();
        assert!(out.len() < crate::MAX_ANSWER);
        assert!(out.starts_with(b"handshakes capture=on packets=512 dropped=3\n"));
        assert_eq!(out.iter().filter(|b| **b == b'\n').count(), 513);
    }

    #[test]
    fn capture_off_answers_an_empty_list() {
        let c = Capture::new(State::Off);
        assert_eq!(c.answer(), b"handshakes capture=off packets=0 dropped=0\n");
        assert_eq!(
            Capture::new(State::Failed).answer(),
            b"handshakes capture=failed packets=0 dropped=0\n"
        );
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
