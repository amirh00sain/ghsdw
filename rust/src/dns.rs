//! Minimal DNS wire-format parser/serializer.
//!
//! Only what the fake VPN DNS server needs: one question, A/AAAA answers.

use std::net::IpAddr;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

pub struct DnsQuery {
    pub id: u16,
    /// The question section exactly as received (echoed in the reply).
    pub question: Vec<u8>,
    pub name: String,
    pub qtype: u16,
}

pub fn parse_query(packet: &[u8]) -> anyhow::Result<DnsQuery> {
    if packet.len() < 12 {
        anyhow::bail!("DNS query too short");
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount != 1 {
        anyhow::bail!("expected exactly one DNS question");
    }

    let mut offset = 12usize;
    let mut name = String::new();
    loop {
        let len = *packet.get(offset).ok_or_else(|| anyhow::anyhow!("truncated name"))?;
        if len == 0 {
            offset += 1;
            break;
        }
        if len & 0xc0 != 0 {
            anyhow::bail!("compressed names are not supported in queries");
        }
        offset += 1;
        let end = offset
            .checked_add(len as usize)
            .ok_or_else(|| anyhow::anyhow!("bad label length"))?;
        let label = packet.get(offset..end).ok_or_else(|| anyhow::anyhow!("truncated label"))?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
        offset = end;
    }
    if offset + 4 > packet.len() {
        anyhow::bail!("truncated question footer");
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);

    Ok(DnsQuery {
        id,
        question: packet[12..offset + 4].to_vec(),
        name,
        qtype,
    })
}

pub fn build_response(query: &DnsQuery, addresses: &[IpAddr]) -> Vec<u8> {
    let wanted_type = if query.qtype == TYPE_AAAA { TYPE_AAAA } else { TYPE_A };
    let answers: Vec<&IpAddr> = addresses
        .iter()
        .filter(|ip| matches!((ip, wanted_type), (IpAddr::V4(_), TYPE_A) | (IpAddr::V6(_), TYPE_AAAA)))
        .collect();

    let mut out = Vec::with_capacity(64 + answers.len() * 24);
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&[0x81, 0x80]); // response, recursion available
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&query.question);

    for ip in answers {
        out.extend_from_slice(&[0xc0, 0x0c]); // pointer to the question name
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&TYPE_A.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes()); // IN
                out.extend_from_slice(&60u32.to_be_bytes()); // TTL
                out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&TYPE_AAAA.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&60u32.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}
