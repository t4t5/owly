//! A receiver's DNS-SD records in action frames (MDNS-2): the Service
//! Response TLV, and the values of the Service Parameters TLV (§3.2).
//!
//! A peer that hears a node's action frames has its records, on whatever
//! channel it hears them. One that waits for the node's multicast mDNS has
//! to share a multicast slot with it, which a radio that can't hop seldom
//! does. A node has no say in what its host announces, so it reads the
//! records from the host's own mDNS responses on their way out.

use alloc::vec::Vec;

use crate::wire::Put;

const MDNS_PORT: [u8; 2] = 5353u16.to_be_bytes();

/// DNS record types.
const PTR: u16 = 12;
const TXT: u16 = 16;
const SRV: u16 = 33;

/// Service Response name codes (§3.2 and open question 11).
const CODE_OWN_NAME: u16 = 0xc000;
const CODE_AIRPLAY: u16 = 0xc001;
const CODE_RAOP: u16 = 0xc004;
const CODE_AIRDROP: u16 = 0xc007;
const CODE_LOCAL: u16 = 0xc00c;

/// TXT data longer than this isn't carried: action frames have to stay
/// small.
const MAX_TXT: usize = 255;

/// A DNS name as its labels, without the root.
pub type Name = Vec<Vec<u8>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// The instance: one label before the record's own name.
    Ptr(Vec<u8>),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        /// The host's label, under `.local`.
        host: Vec<u8>,
    },
    Txt(Vec<u8>),
}

impl Data {
    /// DNS labels compare without ASCII case, but TXT bytes are opaque.
    pub(crate) fn matches(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Ptr(a), Self::Ptr(b)) => a.eq_ignore_ascii_case(b),
            (
                Self::Srv {
                    priority: p,
                    weight: w,
                    port,
                    host,
                },
                Self::Srv {
                    priority: p2,
                    weight: w2,
                    port: port2,
                    host: host2,
                },
            ) => (p, w, port) == (p2, w2, port2) && host.eq_ignore_ascii_case(host2),
            _ => self == other,
        }
    }
}

/// One record a node carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub data: Data,
}

impl Record {
    pub(crate) fn is_airdrop(&self) -> bool {
        service_code(&self.name) == Some(CODE_AIRDROP)
    }

    pub(crate) fn is_airplay_sink(&self) -> bool {
        matches!(self.data, Data::Srv { port: 1.., .. })
            && service_code(&self.name) == Some(CODE_AIRPLAY)
    }

    pub(crate) fn kind(&self) -> u16 {
        match self.data {
            Data::Ptr(_) => PTR,
            Data::Srv { .. } => SRV,
            Data::Txt(_) => TXT,
        }
    }

    /// PTRs share a browse name, with one record per target. An instance
    /// has just one SRV and one TXT.
    pub fn replaces(&self, other: &Record) -> bool {
        self.kind() == other.kind()
            && same_name(&self.name, &other.name)
            && (!matches!(self.data, Data::Ptr(_)) || self.data.matches(&other.data))
    }
}

pub(crate) fn same_name(a: &[Vec<u8>], b: &[Vec<u8>]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

fn service_code(name: &[Vec<u8>]) -> Option<u16> {
    [
        (&b"_airdrop"[..], CODE_AIRDROP),
        (b"_airplay", CODE_AIRPLAY),
        (b"_raop", CODE_RAOP),
    ]
    .into_iter()
    .find_map(|(service, code)| ends_with(name, &[service, b"_tcp", b"local"]).then_some(code))
}

fn ends_with(name: &[Vec<u8>], suffix: &[&[u8]]) -> bool {
    name.len() >= suffix.len()
        && name[name.len() - suffix.len()..]
            .iter()
            .zip(suffix)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// CRC-8 with polynomial `0x07`, from 0.
fn crc8(bytes: impl Iterator<Item = u8>) -> u8 {
    bytes.fold(0, |mut c, b| {
        c ^= b;
        for _ in 0..8 {
            c = if c & 0x80 != 0 {
                (c << 1) ^ 0x07
            } else {
                c << 1
            };
        }
        c
    })
}

/// The Service Parameters value for a record name: the CRC-8 of the name as
/// DNS writes it, in lower case.
pub fn value(name: &[Vec<u8>]) -> u8 {
    let wire = name
        .iter()
        .flat_map(|l| {
            core::iter::once(l.len() as u8).chain(l.iter().map(|b| b.to_ascii_lowercase()))
        })
        .chain(core::iter::once(0));
    crc8(wire)
}

/// Writes the Service Parameters TLV's value: the SUI, and `values` as a
/// mask and a byte for each of its bits.
pub fn put_params(out: &mut Vec<u8>, sui: u16, values: impl Iterator<Item = u8>) {
    let mut mask = 0u32;
    let mut bytes = [0u8; 32];
    for v in values {
        mask |= 1 << (v / 8);
        bytes[(v / 8) as usize] |= 1 << (v % 8);
    }
    out.extend_from_slice(&[0; 3]);
    out.le16(sui);
    out.le32(mask);
    out.extend(bytes.into_iter().filter(|b| *b != 0));
}

fn put_label(out: &mut Vec<u8>, label: &[u8]) {
    let label = &label[..label.len().min(63)];
    out.u8(label.len() as u8);
    out.extend_from_slice(label);
}

/// Writes a Service Response TLV value (MDNS-2). Names without a service
/// code use the generic `.local` suffix.
pub fn put_response(out: &mut Vec<u8>, record: &Record) {
    // The labels before the service's name, then its code.
    let mut name = Vec::new();
    let (code, suffix) = service_code(&record.name).map_or((CODE_LOCAL, 1), |code| (code, 3));
    let own = record.name.len().saturating_sub(suffix);
    for label in &record.name[..own] {
        put_label(&mut name, label);
    }
    name.be16(code);
    let mut data = Vec::new();
    match &record.data {
        Data::Ptr(instance) => {
            put_label(&mut data, instance);
            data.be16(CODE_OWN_NAME);
        }
        Data::Srv {
            priority,
            weight,
            port,
            host,
        } => {
            data.be16(*priority);
            data.be16(*weight);
            data.be16(*port);
            put_label(&mut data, host);
            data.be16(CODE_LOCAL);
        }
        Data::Txt(txt) => data.extend_from_slice(txt),
    }
    out.le16(name.len() as u16 + 1);
    out.extend_from_slice(&name);
    out.u8(record.kind() as u8);
    out.le16(data.len() as u16);
    out.le16(0);
    out.extend_from_slice(&data);
}

/// Reads the DNS name at `at`, following compression pointers.
fn read_name(mut msg: &[u8], mut at: usize) -> Option<Name> {
    let mut labels = Vec::new();
    let mut expanded = 1; // Include the root in the 255-byte limit.
    // A name has at most 127 labels; more hops than that is a loop.
    for _ in 0..128 {
        let len = *msg.get(at)? as usize;
        match len {
            0 => return Some(labels),
            1..=63 if expanded + 1 + len <= 255 => {
                expanded += 1 + len;
                labels.push(msg.get(at + 1..at + 1 + len)?.to_vec());
                at += 1 + len;
            }
            _ if len & 0xc0 == 0xc0 => {
                // A pointer refers to a prior occurrence of the suffix.
                let target = (len & 0x3f) << 8 | *msg.get(at + 1)? as usize;
                msg = &msg[..at];
                at = target;
            }
            _ => return None,
        }
    }
    None
}

/// The offset just past the DNS name at `at`.
fn skip_name(msg: &[u8], mut at: usize) -> Option<usize> {
    loop {
        match *msg.get(at)? as usize {
            0 => return Some(at + 1),
            len if len & 0xc0 == 0xc0 => return Some(at + 2),
            len => at += 1 + len,
        }
    }
}

/// AirDrop records in the host's IPv6 mDNS response
/// (MDNS-2), each with whether it still stands. A TTL of 0 withdraws it.
/// The TLV carries a service's PTR to an instance, and that instance's
/// TXT and SRV to a host under `.local`.
///
/// This lists encodable AirDrop records only. It omits TTL durations and
/// replacements that invalidate a cached record without supplying a new
/// one. The node handles those updates and optional AirPlay records itself.
pub fn announced(packet: &[u8]) -> Vec<(Record, bool)> {
    announcements(packet, false)
        .into_iter()
        .filter_map(|change| match change {
            Change::Record(record, ttl) => Some((record, ttl != 0)),
            Change::Forget { .. } => None,
        })
        .collect()
}

pub(crate) enum Change {
    /// The record and how long to carry it in seconds (zero withdraws it).
    Record(Record, u32),
    /// A replacement invalidates the previous value without being carried.
    Forget { name: Name, kind: u16 },
}

/// The encoded name must fill the rest of RDATA exactly. Only compression
/// pointers can refer to bytes elsewhere in the message.
fn rdata_name(msg: &[u8], start: usize, end: usize) -> Option<Name> {
    if skip_name(msg.get(..end)?, start)? != end {
        return None;
    }
    read_name(msg, start)
}

pub(crate) fn announcements(packet: &[u8], airplay: bool) -> Vec<Change> {
    let mut out = Vec::new();
    // Multicast and QU replies use port 5353 at both ends (RFC 6762 §6).
    // Legacy replies to ephemeral ports have shortened TTLs.
    let Some(msg) = packet
        .get(48..)
        .filter(|_| packet[6] == 17 && packet[40..42] == MDNS_PORT && packet[42..44] == MDNS_PORT)
        .filter(|m| m.len() >= 12 && m[2] & 0x80 != 0)
    else {
        return out;
    };
    let count = |at: usize| u16::from_be_bytes([msg[at], msg[at + 1]]) as usize;
    let mut at = 12;
    for _ in 0..count(4) {
        match skip_name(msg, at) {
            Some(next) => at = next + 4,
            None => return out,
        }
    }
    for _ in 0..count(6) + count(8) + count(10) {
        let Some((name, fixed)) = read_name(msg, at).zip(skip_name(msg, at)) else {
            break;
        };
        let Some(header) = msg.get(fixed..fixed + 10) else {
            break;
        };
        let ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let start = fixed + 10;
        let Some(rdata) =
            msg.get(start..start + u16::from_be_bytes([header[8], header[9]]) as usize)
        else {
            break;
        };
        at = start + rdata.len();
        // Internet class, with or without the cache-flush bit.
        if u16::from_be_bytes([header[2], header[3]]) & 0x7fff != 1 {
            continue;
        }
        let Some(code) = service_code(&name) else {
            continue;
        };
        if code != CODE_AIRDROP && !airplay {
            continue;
        }
        let instance = name.len() == 4;
        let data = match (u16::from_be_bytes([header[0], header[1]]), instance) {
            (PTR, false) if name.len() == 3 => match rdata_name(msg, start, at) {
                Some(mut target) if target.len() == 4 && same_name(&target[1..], &name) => {
                    Data::Ptr(target.swap_remove(0))
                }
                _ => continue,
            },
            (SRV, true) if rdata.len() > 6 => match rdata_name(msg, start + 6, at) {
                Some(mut target) if target.len() == 2 && ends_with(&target, &[b"local"]) => {
                    Data::Srv {
                        priority: u16::from_be_bytes([rdata[0], rdata[1]]),
                        weight: u16::from_be_bytes([rdata[2], rdata[3]]),
                        port: u16::from_be_bytes([rdata[4], rdata[5]]),
                        host: target.swap_remove(0),
                    }
                }
                // A new target supersedes the old endpoint even if we can't
                // encode it, including the root (unavailable, RFC 2782).
                Some(_) if ttl != 0 => {
                    out.push(Change::Forget { name, kind: SRV });
                    continue;
                }
                _ => continue,
            },
            (TXT, true) if rdata.len() <= MAX_TXT => Data::Txt(rdata.to_vec()),
            (TXT, true) if ttl != 0 => {
                out.push(Change::Forget { name, kind: TXT });
                continue;
            }
            _ => continue,
        };
        // AirDrop announces in bursts (MDNS-7). Give other publishers up
        // to one typical SRV lifetime, even for long-lived PTRs and TXTs.
        let limit = if code == CODE_AIRDROP { 15 } else { 120 };
        out.push(Change::Record(Record { name, data }, ttl.min(limit)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn name(labels: &[&str]) -> Name {
        labels.iter().map(|l| l.as_bytes().to_vec()).collect()
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn airdrop() -> Vec<Record> {
        let instance = name(&["0123456789ab", "_airdrop", "_tcp", "local"]);
        vec![
            Record {
                name: name(&["_airdrop", "_tcp", "local"]),
                data: Data::Ptr(b"0123456789ab".to_vec()),
            },
            Record {
                name: instance.clone(),
                data: Data::Srv {
                    priority: 0,
                    weight: 0,
                    port: 8770,
                    host: b"host".to_vec(),
                },
            },
            Record {
                name: instance,
                data: Data::Txt(vec![0]),
            },
        ]
    }

    // spec: MDNS-2, T-AWDL-4
    #[test]
    fn records_are_written_with_their_name_codes() {
        let r = airdrop();
        let mut out = Vec::new();
        put_response(&mut out, &r[0]);
        // The service's code alone, PTR, then the instance before c000.
        assert_eq!(out, hex("0300c0070c0f0000000c303132333435363738396162c000"));
        out.clear();
        put_response(&mut out, &r[1]);
        assert_eq!(
            out,
            hex("10000c303132333435363738396162c007210d00000000000000224204686f7374c00c")
        );
        out.clear();
        put_response(&mut out, &r[2]);
        assert_eq!(out, hex("10000c303132333435363738396162c007100100000000"));
    }

    // spec: MDNS-2
    #[test]
    fn a_name_has_one_value_whatever_its_case() {
        // The check value of this CRC.
        assert_eq!(crc8(b"123456789".iter().copied()), 0xf4);
        assert_eq!(value(&name(&["_airdrop", "_tcp", "local"])), 158);
        assert_eq!(
            value(&name(&["_appSvcPrePair", "_tcp", "local"])),
            value(&name(&["_appsvcprepair", "_tcp", "local"]))
        );
        assert_eq!(value(&name(&["_appsvcprepair", "_tcp", "local"])), 45);
    }

    // spec: MDNS-2
    #[test]
    fn values_are_a_mask_and_a_byte_per_bit() {
        // As an iPhone with four names announced them.
        let mut out = Vec::new();
        put_params(&mut out, 0x15, [4, 32, 45, 102].into_iter());
        assert_eq!(out, hex("00000015003110000010012040"));
        // The service's name, and the instance's once for its two records.
        out.clear();
        put_params(&mut out, 0x54, airdrop().iter().map(|r| value(&r.name)));
        assert_eq!(value(&airdrop()[1].name), 246);
        // 158 and 246: bit 6 of bytes 19 and 30.
        assert_eq!(out, hex("0000005400000008404040"));
        // None: as a node without records sends it.
        out.clear();
        put_params(&mut out, 0, core::iter::empty());
        assert_eq!(out, [0; 9]);
    }

    /// The host's packet announcing a receiver: PTR, SRV, TXT and AAAA, with
    /// names compressed.
    fn announcement(ttl: u32) -> Vec<u8> {
        let mut m = hex("000084000000000400000000");
        let service = m.len();
        m.extend_from_slice(b"\x08_airdrop\x04_tcp\x05local\x00");
        m.extend_from_slice(&[0, 12, 0, 1]);
        m.extend_from_slice(&ttl.to_be_bytes());
        m.extend_from_slice(&[0, 15]);
        let instance = m.len();
        m.extend_from_slice(b"\x0c0123456789ab");
        m.extend_from_slice(&[0xc0, service as u8]);
        // SRV
        m.extend_from_slice(&[0xc0, instance as u8, 0, 33, 0x80, 1]);
        m.extend_from_slice(&ttl.to_be_bytes());
        m.extend_from_slice(&[0, 13, 0, 0, 0, 0, 0x22, 0x43]);
        let host = m.len();
        m.extend_from_slice(b"\x04host");
        m.extend_from_slice(&[0xc0, (service + 14) as u8]);
        // TXT
        m.extend_from_slice(&[0xc0, instance as u8, 0, 16, 0x80, 1]);
        m.extend_from_slice(&ttl.to_be_bytes());
        m.extend_from_slice(&[0, 10]);
        m.extend_from_slice(b"\x09flags=137");
        // AAAA
        m.extend_from_slice(&[0xc0, host as u8, 0, 28, 0x80, 1]);
        m.extend_from_slice(&ttl.to_be_bytes());
        m.extend_from_slice(&[0, 16]);
        m.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        // IPv6 and UDP headers, of which the next header and ports count.
        let mut packet = vec![0u8; 48];
        packet[6] = 17;
        packet[40..42].copy_from_slice(&MDNS_PORT);
        packet[42..44].copy_from_slice(&MDNS_PORT);
        packet.extend_from_slice(&m);
        packet
    }

    // spec: MDNS-2
    #[test]
    fn an_announcement_gives_the_receivers_records() {
        let records = announced(&announcement(120));
        assert!(records.iter().all(|(_, alive)| *alive));
        let records: Vec<Record> = records.into_iter().map(|(r, _)| r).collect();
        let mut expect = airdrop();
        expect[1].data = Data::Srv {
            priority: 0,
            weight: 0,
            port: 8771,
            host: b"host".to_vec(),
        };
        expect[2].data = Data::Txt(b"\x09flags=137".to_vec());
        assert_eq!(records, expect);
        // A goodbye withdraws them.
        assert!(announced(&announcement(0)).iter().all(|(_, alive)| !alive));
        // A query, and TCP to the same port, say nothing.
        let mut query = announcement(120);
        query[48 + 2] = 0;
        assert_eq!(announced(&query), []);
        let mut tcp = announcement(120);
        tcp[6] = 6;
        assert_eq!(announced(&tcp), []);
        let mut goodbye = announcement(0);
        goodbye[40..42].copy_from_slice(&53u16.to_be_bytes());
        assert_eq!(announced(&goodbye), []);
    }

    #[test]
    fn record_names_fill_their_rdata_before_following_pointers() {
        let msg = b"\x04host\x00\x03one\xc0\x00\x00";
        assert_eq!(rdata_name(msg, 6, 12), Some(name(&["one", "host"])));
        assert_eq!(rdata_name(msg, 6, 6), None);
        assert_eq!(rdata_name(msg, 6, 11), None);
        assert_eq!(rdata_name(msg, 6, 13), None);
        assert_eq!(rdata_name(b"\xc0\x02\x04host\x00", 0, 2), None);
    }

    #[test]
    fn a_packet_cut_short_or_looping_is_read_as_far_as_it_goes() {
        let whole = announcement(120);
        for len in 0..whole.len() {
            assert!(announced(&whole[..len]).len() <= 3);
        }
        // A name that points at itself.
        let mut looping = whole.clone();
        looping[48 + 12] = 0xc0;
        looping[48 + 13] = 12;
        assert_eq!(announced(&looping), []);
    }
}
