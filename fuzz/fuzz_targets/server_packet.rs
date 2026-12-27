#![no_main]
//! The server role: an `Endpoint` listening on port 5201 answers a scripted client (SYN, third
//! ACK, MP_JOIN), then takes fuzzed segments on those 4-tuples and from new client ports, with
//! MPTCP options built from the connection's keys, application calls and timer jumps. Raw
//! mode feeds IP packets as they are.
//!
//! Every packet the endpoint writes must parse, with options that walk and MPTCP options that
//! parse, and once `handle_timeout(t)` and the packets it made due are done, no deadline may
//! be left at or before `t`: a driver that sleeps until `poll_timeout` would spin.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use mptcp_rs::crypto::{add_addr_hmac, join_hmac, key_token_idsn};
use mptcp_rs::wire::mptcp::{
    self, CAP_A, CAP_H, DataAck, Dsn, Dss, Mapping, MpCapable, MpJoin, MptcpOption, dss_checksum,
};
use mptcp_rs::wire::packet::{Segment, TcpFlags, build, parse};
use mptcp_rs::wire::tcp_options::{TcpOpt, walk, write_mss, write_sack_permitted, write_ws};
use mptcp_rs::{
    CongestionControlKind, ConnectionHandle, Endpoint, Event, Instant, ListenConfig, SubflowId,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

const CLIENT_KEY: u64 = 0x0102_0304_0506_0708;
const CLIENT_NONCE: u32 = 0xa1a2_a3a4;
const ISS: u32 = 1000;
const PORT: u16 = 5201;

/// One client 4-tuple: the client's next sequence number and the end of what the server sent.
struct Flow {
    client: SocketAddr,
    server: SocketAddr,
    snd: u32,
    rcv: Option<u32>,
    /// The server's MP_JOIN nonce, or its key and checksum decision (its SYN/ACK).
    nonce: Option<u32>,
    key: Option<u64>,
    csum: bool,
}

struct Harness {
    ep: Endpoint<ChaCha20Rng>,
    now: Instant,
    v6: bool,
    listen: (SocketAddr, ListenConfig),
    listening: bool,
    /// `flows[0]` is the initial subflow, `flows[1]` the join when there is one.
    flows: Vec<Flow>,
    joined: bool,
    handles: Vec<ConnectionHandle>,
    subflows: Vec<SubflowId>,
    /// The client's next DSN, and the end of the server's highest mapping.
    cdsn: u64,
    sdsn: u64,
}

fn ip(v6: bool, last: u8) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, u16::from(last)))
    } else {
        IpAddr::V4(Ipv4Addr::new(10, 0, last, 2))
    }
}

fn encode(o: MptcpOption, out: &mut Vec<u8>) {
    let mut buf = [0u8; 40];
    if let Ok(n) = mptcp::encode(&o, &mut buf) {
        out.extend_from_slice(&buf[..n]);
    }
}

/// A well-formed-header option of one of the signal subtypes (ADD_ADDR, REMOVE_ADDR, MP_PRIO,
/// MP_TCPRST): `sel` picks subtype and length, `b` fills the rest (as `handle_packet`).
fn synth(sel: u8, b: &[u8]) -> Vec<u8> {
    let n = usize::from(sel / 4);
    let (st, len) = match sel % 4 {
        0 => (3, [8, 10, 16, 18, 20, 22, 28, 30][n % 8]),
        1 => (4, 4 + n % 37),
        2 => (5, 3),
        _ => (8, 4),
    };
    let mut o = vec![0; len];
    for (i, x) in o[2..].iter_mut().enumerate() {
        *x = b.get(i).copied().unwrap_or(0);
    }
    o[0] = 30;
    o[1] = len as u8;
    let low = if st == 3 {
        o[2] & 0x0e | u8::from(matches!(len, 8 | 10 | 20 | 22))
    } else {
        o[2] & 0x0f
    };
    o[2] = st << 4 | low;
    o
}

impl Harness {
    fn client_idsn() -> u64 {
        key_token_idsn(CLIENT_KEY).1
    }

    fn flow(&mut self, client: SocketAddr) -> usize {
        if let Some(i) = self.flows.iter().position(|f| f.client == client) {
            return i;
        }
        let server = SocketAddr::new(ip(self.v6, 1), PORT);
        self.flows.push(Flow {
            client,
            server,
            snd: ISS,
            rcv: None,
            nonce: None,
            key: None,
            csum: false,
        });
        self.flows.len() - 1
    }

    /// Sends one segment from flow `i`; a segment at the flow's `snd` advances it.
    fn send(
        &mut self,
        i: usize,
        seq: u32,
        ack: u32,
        flags: TcpFlags,
        wnd: u16,
        o: &[u8],
        p: &[u8],
    ) {
        let f = &mut self.flows[i];
        let seg = Segment {
            src: f.client,
            dst: f.server,
            seq: mptcp_rs::SeqNum(seq),
            ack: mptcp_rs::SeqNum(ack),
            flags,
            wnd,
            options: o,
            payload: p,
        };
        let mut buf = [0u8; 2048];
        // Options longer than 40 octets make `build` fail; such a segment is not sent.
        let Ok(n) = build(&seg, 0, &mut buf) else {
            return;
        };
        if seq == f.snd {
            let len = p.len()
                + usize::from(flags.contains(TcpFlags::SYN))
                + usize::from(flags.contains(TcpFlags::FIN));
            f.snd = f.snd.wrapping_add(len as u32);
        }
        self.ep.handle_packet(self.now, &buf[..n]);
        self.drain();
    }

    /// Sends everything due; checks it and tracks sequence numbers, keys, nonces and DSNs.
    fn drain(&mut self) {
        let mut buf = vec![0u8; 65535];
        while let Some(n) = self.ep.poll_transmit(self.now, &mut buf) {
            let seg = parse(&buf[..n]).expect("the endpoint's packets parse");
            let mut mptcp_opts = Vec::new();
            for o in walk(seg.options) {
                match o {
                    Ok(TcpOpt::Mptcp(raw)) => {
                        mptcp_opts.push(mptcp::parse(raw).expect("its MPTCP options parse"))
                    }
                    Ok(_) => {}
                    Err(e) => panic!("its options walk: {e:?} in {:?}", seg.options),
                }
            }
            let syn = seg.flags.contains(TcpFlags::SYN);
            let len = seg.payload.len() as u32
                + u32::from(syn)
                + u32::from(seg.flags.contains(TcpFlags::FIN));
            let end = seg.seq.0.wrapping_add(len);
            let ack = seg.flags.contains(TcpFlags::ACK);
            let known = self
                .flows
                .iter()
                .position(|f| f.client == seg.dst && f.server == seg.src);
            // A join the server opens to a client address is a flow of its own.
            let i = match known {
                None if syn && !ack && self.flows.len() < 72 => {
                    self.flows.push(Flow {
                        client: seg.dst,
                        server: seg.src,
                        snd: ISS,
                        rcv: None,
                        nonce: None,
                        key: None,
                        csum: false,
                    });
                    self.flows.len() - 1
                }
                None => continue,
                Some(i) => i,
            };
            let f = &mut self.flows[i];
            if syn || f.rcv.is_none_or(|r| end.wrapping_sub(r) as i32 > 0) {
                f.rcv = Some(end);
            }
            for o in &mptcp_opts {
                match *o {
                    MptcpOption::Join(MpJoin::SynAck { nonce, .. } | MpJoin::Syn { nonce, .. }) => {
                        f.nonce = Some(nonce)
                    }
                    MptcpOption::Capable(c) if syn => {
                        f.key = c.sender_key;
                        f.csum = c.flags & CAP_A != 0;
                    }
                    // The end of the server's mappings on the connection's two subflows.
                    MptcpOption::Dss(Dss {
                        mapping: Some(m), ..
                    }) if i == 0 || (i == 1 && self.joined) => {
                        let Dsn::Dsn64(dsn) = m.dsn else { continue };
                        let e = dsn.wrapping_add(u64::from(m.data_len));
                        if e.wrapping_sub(self.sdsn) as i64 > 0 {
                            self.sdsn = e;
                        }
                    }
                    _ => {}
                }
            }
        }
        while let Some((h, e)) = self.ep.poll_event() {
            match e {
                Event::Accepted { .. } if self.handles.len() < 8 => self.handles.push(h),
                Event::SubflowUp { subflow } if self.subflows.len() < 8 => {
                    self.subflows.push(subflow)
                }
                _ => {}
            }
        }
    }

    /// Advances the clock to `to` through each deadline on the way (at most 64 of them), then
    /// checks that no deadline is left behind.
    fn tick(&mut self, to: Instant) {
        for _ in 0..64 {
            match self.ep.poll_timeout() {
                Some(d) if d <= to => {
                    self.now = self.now.max(d);
                    self.ep.handle_timeout(self.now);
                    self.drain();
                }
                _ => break,
            }
        }
        self.now = self.now.max(to);
        for _ in 0..4 {
            if !self.ep.poll_timeout().is_some_and(|d| d <= self.now) {
                return;
            }
            self.ep.handle_timeout(self.now);
            self.drain();
        }
        panic!(
            "poll_timeout {:?} stays at or before {:?} after handle_timeout",
            self.ep.poll_timeout(),
            self.now
        );
    }

    /// The scripted handshake: SYN (MPTCP or not, A or not), the third ACK in its 20-octet or
    /// data form, then an MP_JOIN from a second address when asked.
    fn prefix(&mut self, offer: bool, a: bool, data: bool, join: bool) {
        let client = SocketAddr::new(ip(self.v6, 9), 40000);
        let i = self.flow(client);
        let mut o = vec![0u8; 12];
        let mut n = write_mss(&mut o, 1460);
        n += write_ws(&mut o[n..], 7);
        n += write_sack_permitted(&mut o[n..]);
        o.truncate(n);
        if offer {
            let flags = if a { CAP_H | CAP_A } else { CAP_H };
            o.extend_from_slice(&[30, 4, 0x01, flags]);
        }
        self.send(i, ISS, 0, TcpFlags::SYN, 65535, &o, &[]);
        let Some(rcv) = self.flows[i].rcv else {
            return;
        };
        let (key, csum) = (self.flows[i].key, self.flows[i].csum);
        let payload = [0x5au8; 100];
        let p: &[u8] = if data && key.is_some() { &payload } else { &[] };
        let mut o = Vec::new();
        if let Some(key) = key {
            let dsn = Self::client_idsn().wrapping_add(1);
            encode(
                MptcpOption::Capable(MpCapable {
                    version: 1,
                    flags: if csum { CAP_H | CAP_A } else { CAP_H },
                    sender_key: Some(CLIENT_KEY),
                    receiver_key: Some(key),
                    data_len: (!p.is_empty()).then_some(p.len() as u16),
                    checksum: (!p.is_empty() && csum)
                        .then(|| dss_checksum(dsn, 1, p.len() as u16, &[p])),
                }),
                &mut o,
            );
            self.cdsn = dsn.wrapping_add(p.len() as u64);
            self.sdsn = key_token_idsn(key).1.wrapping_add(1);
        }
        o.resize(o.len().next_multiple_of(4), 1);
        self.send(i, ISS + 1, rcv, TcpFlags::ACK, 512, &o, p);
        let Some(key) = key.filter(|_| join) else {
            return;
        };
        let client = SocketAddr::new(ip(self.v6, 8), 40001);
        let j = self.flow(client);
        let mut o = Vec::new();
        encode(
            MptcpOption::Join(MpJoin::Syn {
                backup: false,
                addr_id: 1,
                token: key_token_idsn(key).0,
                nonce: CLIENT_NONCE,
            }),
            &mut o,
        );
        let mut w = [0u8; 8];
        let n = write_mss(&mut w, 1460) + write_ws(&mut w[4..], 7);
        o.extend_from_slice(&w[..n]);
        self.send(j, ISS, 0, TcpFlags::SYN, 65535, &o, &[]);
        let (Some(rcv), Some(nonce)) = (self.flows[j].rcv, self.flows[j].nonce) else {
            return;
        };
        let mut o = Vec::new();
        let mac = join_hmac(CLIENT_KEY, key, CLIENT_NONCE, nonce);
        let hmac160 = mac[..20].try_into().unwrap();
        encode(MptcpOption::Join(MpJoin::Ack { hmac160 }), &mut o);
        self.send(j, ISS + 1, rcv, TcpFlags::ACK, 512, &o, &[]);
        self.joined = true;
    }

    /// The MPTCP option `sel` picks, built from the connection's keys and DSNs, for a segment
    /// with `seq` and `payload` on flow `i`; `p` tunes it.
    fn synthesize(&self, i: usize, seq: u32, sel: u8, p: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut o = Vec::new();
        let first = &self.flows[0];
        let key = self.flows[i].key.or(first.key).unwrap_or(0);
        let used = if self.flows[i].key.is_some() {
            self.flows[i].csum
        } else {
            first.csum
        };
        let pick = u16::from_be_bytes([p[0], p[1]]);
        let ssn = seq.wrapping_sub(ISS);
        let csum = |dsn: u64, ssn: u32, len: u16, data: &[u8]| {
            (used != (p[3] & 0x80 != 0)).then(|| {
                let c = dss_checksum(dsn, ssn, len, &[data]);
                if p[3] & 0x40 != 0 { !c } else { c }
            })
        };
        let data_ack = |sdsn: u64| match p[2] & 3 {
            0 => None,
            1 => Some(DataAck::Ack32(sdsn.wrapping_sub(u64::from(pick)) as u32)),
            _ => Some(DataAck::Ack64(sdsn.wrapping_sub(u64::from(pick)))),
        };
        let dsn_form = |d: u64| {
            if p[2] & 4 != 0 {
                Dsn::Dsn32(d as u32)
            } else {
                Dsn::Dsn64(d)
            }
        };
        match sel % 12 {
            // A mapping of this payload at the client's next DSN (the DATA_FIN folded in on
            // demand), with a DATA_ACK of the server's data.
            0 => {
                let fin = p[2] & 8 != 0;
                let dsn = self.cdsn.wrapping_add(u64::from(p[3] & 0x0f));
                let len = (payload.len() as u16).wrapping_add(u16::from(fin));
                let len = if p[2] & 0x10 != 0 { pick } else { len };
                encode(
                    MptcpOption::Dss(Dss {
                        data_fin: fin,
                        data_ack: data_ack(self.sdsn),
                        mapping: Some(Mapping {
                            dsn: dsn_form(dsn),
                            ssn,
                            data_len: len,
                            checksum: csum(dsn, ssn, len, payload),
                        }),
                    }),
                    &mut o,
                );
            }
            1 => encode(
                MptcpOption::Dss(Dss {
                    data_fin: false,
                    data_ack: data_ack(self.sdsn).or(Some(DataAck::Ack64(self.sdsn))),
                    mapping: None,
                }),
                &mut o,
            ),
            // A bare DATA_FIN, or the infinite mapping.
            2 | 3 => {
                let fin = sel % 12 == 2;
                let dsn = self.cdsn.wrapping_sub(u64::from(p[3]));
                let (ssn, len) = if fin { (0, 1) } else { (ssn, 0) };
                let checksum = if fin {
                    csum(dsn, 0, 1, &[])
                } else {
                    csum(0, 0, 0, &[]).map(|_| 0)
                };
                encode(
                    MptcpOption::Dss(Dss {
                        data_fin: fin,
                        data_ack: data_ack(self.sdsn),
                        mapping: Some(Mapping {
                            dsn: dsn_form(dsn),
                            ssn,
                            data_len: len,
                            checksum,
                        }),
                    }),
                    &mut o,
                );
            }
            // MP_CAPABLE in its third-ACK forms, the keys right or not.
            4 => {
                let dsn = Self::client_idsn().wrapping_add(1);
                let data = p[2] & 8 != 0 && !payload.is_empty();
                encode(
                    MptcpOption::Capable(MpCapable {
                        version: 1 + (p[3] >> 6),
                        flags: (if used { CAP_H | CAP_A } else { CAP_H }) ^ (p[3] & 0x2f),
                        sender_key: Some(CLIENT_KEY ^ u64::from(p[0] & 1)),
                        receiver_key: Some(key ^ u64::from(p[0] & 2)),
                        data_len: data.then_some(payload.len() as u16),
                        checksum: data
                            .then(|| csum(dsn, 1, payload.len() as u16, payload))
                            .flatten(),
                    }),
                    &mut o,
                );
            }
            // MP_JOIN: the third-ACK HMAC (right unless `p` says), or a SYN with our token.
            5 => {
                let nonce = self.flows[i].nonce.unwrap_or(0);
                let mut mac = join_hmac(CLIENT_KEY, key, CLIENT_NONCE, nonce);
                mac[usize::from(p[0] % 32)] ^= p[1];
                let hmac160 = mac[..20].try_into().unwrap();
                encode(MptcpOption::Join(MpJoin::Ack { hmac160 }), &mut o);
            }
            // An MP_JOIN SYN with the server's token, or the SYN/ACK answering a join the server
            // opened, its HMAC right unless `p` says.
            6 if p[2] & 2 != 0 => {
                let nonce = self.flows[i].nonce.unwrap_or(0);
                let mac = join_hmac(CLIENT_KEY, key, CLIENT_NONCE, nonce);
                let hmac64 = u64::from_be_bytes(mac[..8].try_into().unwrap()) ^ u64::from(p[1]);
                encode(
                    MptcpOption::Join(MpJoin::SynAck {
                        backup: p[2] & 1 != 0,
                        addr_id: p[3],
                        hmac64,
                        nonce: CLIENT_NONCE,
                    }),
                    &mut o,
                );
            }
            6 => encode(
                MptcpOption::Join(MpJoin::Syn {
                    backup: p[2] & 1 != 0,
                    addr_id: p[3],
                    token: key_token_idsn(key).0 ^ u32::from(p[0] & 1),
                    nonce: CLIENT_NONCE ^ u32::from(p[1]),
                }),
                &mut o,
            ),
            // ADD_ADDR from the client, its HMAC right unless `p` says, or an echo.
            7 => {
                let echo = p[2] & 1 != 0;
                let addr = if p[2] & 2 != 0 {
                    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, u16::from(p[0])))
                } else {
                    IpAddr::V4(Ipv4Addr::new(10, 0, p[0], 2))
                };
                let port = (p[2] & 4 != 0).then_some(pick);
                let id = p[3];
                let hmac = add_addr_hmac(CLIENT_KEY, key, id, addr, port) ^ u64::from(p[2] >> 7);
                encode(
                    MptcpOption::AddAddr {
                        echo,
                        id,
                        addr,
                        port,
                        hmac: (!echo).then_some(hmac),
                    },
                    &mut o,
                );
            }
            8 => encode(
                MptcpOption::FastClose {
                    receiver_key: key ^ u64::from(p[0] & 1),
                },
                &mut o,
            ),
            9 => encode(
                MptcpOption::Fail {
                    dsn: self.cdsn.wrapping_sub(u64::from(pick)),
                },
                &mut o,
            ),
            10 => o = synth(p[0], &p[1..]),
            _ => o.extend_from_slice(p),
        }
        o
    }

    /// A fuzzed segment on flow `i` from the 10-octet header `d`, taking its options and
    /// payload from the front of `rest`; returns what is left.
    fn segment<'a>(&mut self, i: usize, d: &[u8], rest: &'a [u8]) -> &'a [u8] {
        let sd = i16::from_be_bytes([d[1], d[2]]);
        let ad = i16::from_be_bytes([d[3], d[4]]);
        let flags = TcpFlags(d[5] & 0x3f);
        let olen = usize::from(d[6] % 41).min(rest.len());
        let (opts, rest) = rest.split_at(olen);
        let plen = usize::from(d[7]) * 6;
        let fill = d[5] & 0x40 != 0;
        let plen = if fill { plen } else { plen.min(rest.len()) };
        let pattern = vec![d[7]; plen];
        let (payload, rest) = if fill {
            (&pattern[..], rest)
        } else {
            rest.split_at(plen)
        };
        let f = &self.flows[i];
        let seq = f.snd.wrapping_add_signed(i32::from(sd));
        let ack = f.rcv.unwrap_or(0).wrapping_add_signed(i32::from(ad));
        let mut o = match opts.split_first() {
            Some((&sel, body)) if d[5] & 0x80 != 0 => {
                let mut p = [0u8; 4];
                let k = body.len().min(4);
                p[..k].copy_from_slice(&body[..k]);
                let mut o = self.synthesize(i, seq, sel, &p, payload);
                o.extend_from_slice(&body[k..]);
                o
            }
            _ => opts.to_vec(),
        };
        o.resize(o.len().next_multiple_of(4), 1);
        self.send(i, seq, ack, flags, u16::from(d[8]) << 8, &o, payload);
        // In order on the connection's subflows: the client's DSN moves past the payload.
        if sd == 0 && (i == 0 || (i == 1 && self.joined)) {
            self.cdsn = self.cdsn.wrapping_add(payload.len() as u64);
        }
        rest
    }

    /// An application call on one of the accepted connections, or on the listener.
    fn app(&mut self, d: &[u8]) {
        let now = self.now;
        if d[1] % 12 == 9 {
            if self.listening {
                self.ep.unlisten(self.listen.0);
            } else {
                let _ = self.ep.listen(self.listen.0, self.listen.1.clone());
            }
            self.listening = !self.listening;
            self.drain();
            return;
        }
        let Some(&h) = self
            .handles
            .get(usize::from(d[2]) % self.handles.len().max(1))
        else {
            return;
        };
        let s = (self
            .subflows
            .get(usize::from(d[3]) % self.subflows.len().max(1)))
        .copied()
        .unwrap_or(SubflowId::INITIAL);
        let on = d[3] & 0x80 != 0;
        match d[1] % 12 {
            0 => {
                if let Some(c) = self.ep.connection(h) {
                    let _ = c.write(&vec![d[2]; usize::from(d[3]) * 64]);
                }
            }
            1 => {
                if let Some(c) = self.ep.connection(h) {
                    let _ = c.read(&mut vec![0u8; 1 << (d[3] % 17)]);
                }
            }
            2 => {
                if let Some(c) = self.ep.connection(h) {
                    c.close();
                }
            }
            3 => {
                if let Some(c) = self.ep.connection(h) {
                    c.abort();
                }
            }
            4 => {
                let _ = self.ep.set_backup(now, h, s, on);
            }
            5 => {
                let _ = self.ep.set_local_backup(h, s, on);
            }
            6 => {
                let _ = self.ep.close_subflow(now, h, s);
            }
            7 => {
                let _ = self.ep.remove_address(now, h, ip(self.v6, 1 + d[3] % 2));
            }
            8 => {
                let local = ip(self.v6, 3);
                let remote = SocketAddr::new(ip(self.v6, 9), 40000 + u16::from(d[3] % 2));
                let _ = self.ep.add_subflow(now, h, local, remote, 1500, on);
            }
            10 => {
                if let Some(c) = self.ep.connection(h) {
                    c.set_nodelay(on);
                }
            }
            _ => {}
        }
        self.drain();
    }
}

fuzz_target!(|data: &[u8]| {
    let [mode, conf, rest @ ..] = data else {
        return;
    };
    let (mode, conf) = (*mode, *conf);
    let v6 = mode & 0x80 != 0;
    let mut cfg = ListenConfig::default();
    cfg.connection.checksums = mode & 8 != 0;
    cfg.connection.recv_buffer = [16 << 20, 4096, 65536, 1 << 20][usize::from(conf & 3)];
    if conf & 0x80 != 0 {
        cfg.connection.send_buffer = 4096;
    }
    if conf & 0x40 != 0 {
        cfg.connection.congestion_control = CongestionControlKind::BbrV3;
    }
    cfg.mptcp = conf & 4 == 0;
    cfg.max_half_open = 1 + usize::from((conf >> 3) & 7) * 3;
    let listen = SocketAddr::new(ip(v6, 1), PORT);
    let mut ep = Endpoint::new(ChaCha20Rng::seed_from_u64(2));
    ep.listen(listen, cfg.clone()).unwrap();
    let mut hn = Harness {
        ep,
        now: Instant::from_nanos(1_000_000_000),
        v6,
        listen: (listen, cfg),
        listening: true,
        flows: Vec::new(),
        joined: false,
        handles: Vec::new(),
        subflows: Vec::new(),
        cdsn: 0,
        sdsn: 0,
    };
    if mode & 0x40 == 0 {
        hn.prefix(
            mode & 2 != 0,
            mode & 4 != 0,
            mode & 0x10 != 0,
            mode & 0x20 != 0,
        );
    }
    let mut rest: &[u8] = rest;
    if mode & 1 == 0 {
        // Raw mode: length-prefixed IP packets.
        while let [hi, lo, r @ ..] = rest {
            let n = usize::from(u16::from_be_bytes([*hi, *lo])).min(r.len());
            let (p, r) = r.split_at(n);
            hn.ep.handle_packet(hn.now, p);
            hn.drain();
            let to = hn.now + Duration::from_millis(1);
            hn.tick(to);
            rest = r;
        }
    } else {
        // Structured mode: 10-octet step headers, each followed by its options and payload.
        while rest.len() >= 10 {
            let (d, r) = rest.split_at(10);
            rest = r;
            match d[0] % 8 {
                // Any other flow: the join, a join the server opened, a new client port.
                1 if hn.flows.len() > 1 => {
                    let i = 1 + usize::from(d[9]) % (hn.flows.len() - 1);
                    rest = hn.segment(i, d, rest);
                }
                2 => {
                    let client = SocketAddr::new(ip(v6, 9), 41000 + u16::from(d[9] & 0x3f));
                    let i = hn.flow(client);
                    rest = hn.segment(i, d, rest);
                }
                3 => hn.app(d),
                4 => {
                    let ms = u64::from(u16::from_be_bytes([d[1], d[2]]));
                    let scale = if d[3] & 1 != 0 { 1000 } else { 1 };
                    let to = hn.now + Duration::from_millis(ms * scale);
                    hn.tick(to);
                    continue;
                }
                _ if !hn.flows.is_empty() => rest = hn.segment(0, d, rest),
                _ => {}
            }
            let to = hn.now + Duration::from_millis(u64::from(d[9]));
            hn.tick(to);
        }
    }
    for &h in &hn.handles.clone() {
        if let Some(c) = hn.ep.connection(h) {
            let _ = c.read(&mut vec![0u8; 1 << 16]);
            c.close();
        }
    }
    hn.drain();
    for secs in [1, 30, 200, 400] {
        let to = hn.now + Duration::from_secs(secs);
        hn.tick(to);
    }
});
