//! SMS header parsing for device-originated messages.
//!
//! pycrate-rs decodes NAS down to `EMMULNASTransport.nas_container` and stops,
//! leaving the CP / RP / TP layers as raw bytes. This reads the headers and
//! nothing else: it stops at TP-UDL and never touches user data.
//!
//! Every byte here comes from the modem and is untrusted. The message that
//! motivated this feature is itself malformed — it sets TP-UDHI while its first
//! user-data octet declares a 112-byte header inside an 81-byte field. Nothing
//! in this module may panic on any input.

/// Not `Serialize`: what reaches a report is `summary::MoSms`, built from this.
#[derive(Debug)]
pub struct SmsAttempt {
    pub smsc: Option<String>,
    pub destination: Option<String>,
    pub user_data_len: Option<u8>,
    pub rp_ref: u8,
}

#[derive(Debug)]
pub enum SmsReply {
    Ack { rp_ref: u8 },
    Error { rp_ref: u8, cause: u8 },
}

/// A cursor that yields `None` instead of panicking past the end.
struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn new(b: &'a [u8]) -> Self {
        Cursor { b, i: 0 }
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.i)?;
        self.i += 1;
        Some(v)
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let v = self.b.get(self.i..self.i.checked_add(n)?)?;
        self.i += n;
        Some(v)
    }
}

/// Decodes a swapped-nibble BCD address, dropping the 0xF filler.
fn bcd(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        for nibble in [b & 0x0f, b >> 4] {
            if nibble == 0x0f {
                return s;
            }
            if nibble > 9 {
                return s;
            }
            s.push((b'0' + nibble) as char);
        }
    }
    s
}

/// Parses an uplink CP-DATA carrying RP-DATA (MS to Network).
pub fn parse_mo(bytes: &[u8]) -> Option<SmsAttempt> {
    let mut c = Cursor::new(bytes);
    let _pd_ti = c.u8()?;
    if c.u8()? != 0x01 {
        return None; // not CP-DATA
    }
    let cp_len = c.u8()? as usize;
    let body = c.take(cp_len)?;

    let mut r = Cursor::new(body);
    if r.u8()? != 0x00 {
        return None; // not RP-DATA (MS to Network)
    }
    let rp_ref = r.u8()?;
    let oa_len = r.u8()? as usize;
    r.take(oa_len)?; // RP-OA is empty for MO
    let da_len = r.u8()? as usize;
    let da = r.take(da_len)?;
    let smsc = da.split_first().map(|(_toa, d)| format!("+{}", bcd(d)));
    let _ud_len = r.u8()?;

    let _flags = r.u8()?;
    let _mr = r.u8()?;
    let digits = r.u8()? as usize;
    let _toa = r.u8()?;
    let da_bytes = r.take(digits.div_ceil(2))?;
    let mut destination = bcd(da_bytes);
    destination.truncate(digits);
    let _pid = r.u8()?;
    let _dcs = r.u8()?;
    let user_data_len = r.u8()?;

    Some(SmsAttempt {
        smsc,
        destination: Some(format!("+{destination}")),
        user_data_len: Some(user_data_len),
        rp_ref,
    })
}

/// Parses a downlink CP-DATA carrying RP-ACK or RP-ERROR (Network to MS).
pub fn parse_reply(bytes: &[u8]) -> Option<SmsReply> {
    let mut c = Cursor::new(bytes);
    let _pd_ti = c.u8()?;
    if c.u8()? != 0x01 {
        return None;
    }
    let cp_len = c.u8()? as usize;
    let body = c.take(cp_len)?;

    let mut r = Cursor::new(body);
    let msg_type = r.u8()?;
    let rp_ref = r.u8()?;
    match msg_type {
        0x03 => Some(SmsReply::Ack { rp_ref }),
        0x05 => {
            let cause_len = r.u8()? as usize;
            let cause_bytes = r.take(cause_len)?;
            let cause = *cause_bytes.first()? & 0x7f;
            Some(SmsReply::Error { rp_ref, cause })
        }
        _ => None,
    }
}

/// 3GPP TS 24.011 §8.2.5.4 RP-cause names, for the ones worth naming.
pub fn rp_cause_text(cause: u8) -> &'static str {
    match cause {
        1 => "Unassigned number",
        8 => "Operator determined barring",
        10 => "Call barred",
        21 => "Short message transfer rejected",
        27 => "Destination out of order",
        28 => "Unidentified subscriber",
        29 => "Facility rejected",
        30 => "Unknown subscriber",
        38 => "Network out of order",
        41 => "Temporary failure",
        42 => "Congestion",
        47 => "Resources unavailable",
        50 => "Requested facility not subscribed",
        69 => "Requested facility not implemented",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real uplink SMS from 1786539497, frame 189. Byte literals rather
    /// than a hex string so this crate needs no `hex` dev-dependency; the same
    /// bytes appear as `summary::tests::MO_1`.
    const MO: &[u8] = &[
        0x19, 0x01, 0x6a, 0x00, 0x02, 0x00, 0x07, 0x91, 0x21, 0x60, 0x13, 0x03, 0x00, 0xf4, 0x5e,
        0x41, 0x01, 0x0b, 0x91, 0x71, 0x02, 0x56, 0x51, 0x40, 0xf4, 0x00, 0x04, 0x51, 0x70, 0x00,
        0x00, 0x4d, 0x15, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x8e, 0x2a, 0x5f, 0x1c, 0xa6, 0x8d, 0xdb, 0xe0, 0xe1, 0x35, 0x4c, 0x10, 0x89, 0x03,
        0x30, 0x23, 0x82, 0x13, 0x00, 0x00, 0x00, 0x00, 0x04, 0x73, 0x92, 0x19, 0x94, 0x58, 0x4d,
        0x01, 0x01, 0x4e, 0x02, 0x00, 0x01, 0x2f, 0x10, 0xa0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10,
        0xff, 0xff, 0xff, 0xff, 0x89, 0x00, 0x00, 0x10, 0x00, 0x14, 0x08, 0x3a, 0x65, 0x46, 0x10,
        0x81, 0x31, 0x88, 0x08,
    ];

    /// The RP-ERROR reply, frame 196.
    const REPLY_ERR: &[u8] = &[0x99, 0x01, 0x04, 0x05, 0x02, 0x01, 0x32];

    #[test]
    fn parses_real_mo_sms() {
        let a = parse_mo(MO).unwrap();
        assert_eq!(a.smsc.as_deref(), Some("+12063130004"));
        assert_eq!(a.destination.as_deref(), Some("+17206515044"));
        assert_eq!(a.user_data_len, Some(81));
        assert_eq!(a.rp_ref, 2);
    }

    #[test]
    fn parses_rp_error_reply() {
        match parse_reply(REPLY_ERR).unwrap() {
            SmsReply::Error { rp_ref, cause } => {
                assert_eq!(rp_ref, 2);
                assert_eq!(cause, 50);
            }
            other => panic!("expected RP-ERROR, got {other:?}"),
        }
    }

    #[test]
    fn cause_50_has_a_name() {
        assert_eq!(rp_cause_text(50), "Requested facility not subscribed");
        assert_eq!(rp_cause_text(200), "unknown");
    }

    #[test]
    fn malformed_udh_still_parses_through_udl() {
        // This message sets TP-UDHI with a first user-data octet of 0x70,
        // declaring a 112-byte header inside an 81-byte field. The parser must
        // not care, because it stops at TP-UDL.
        let a = parse_mo(MO).unwrap();
        assert_eq!(a.user_data_len, Some(81));
    }

    #[test]
    fn truncation_never_panics() {
        for n in 0..MO.len() {
            let _ = parse_mo(&MO[..n]);
            let _ = parse_reply(&MO[..n]);
        }
    }

    /// `MO_1` with the CP-user-data length forged past the end of the buffer.
    const FORGED_CP_LEN: &[u8] = &[
        0x19, 0x01, 0xff, 0x00, 0x02, 0x00, 0x07, 0x91, 0x21, 0x60, 0x13, 0x03, 0x00, 0xf4, 0x5e,
        0x41, 0x01,
    ];

    /// RP-DA length 0xFF with 3 bytes left.
    const FORGED_RP_DA_LEN: &[u8] = &[
        0x19, 0x01, 0x6a, 0x00, 0x02, 0x00, 0xff, 0x91, 0x21, 0x60, 0x13, 0x03, 0x00, 0xf4, 0x5e,
        0x41, 0x01,
    ];

    #[test]
    fn forged_lengths_never_panic() {
        let cases: &[&[u8]] = &[
            FORGED_CP_LEN,
            FORGED_RP_DA_LEN,
            // RP-UD length past the CP body.
            &[
                0x19, 0x01, 0x6a, 0x00, 0x02, 0x00, 0x07, 0x91, 0x21, 0x60, 0x13, 0x03, 0x00, 0xf4,
                0xff, 0x41, 0x01,
            ],
            // TP-DA claims 255 digits.
            &[
                0x19, 0x01, 0x6a, 0x00, 0x02, 0x00, 0x07, 0x91, 0x21, 0x60, 0x13, 0x03, 0x00, 0xf4,
                0x5e, 0x41, 0x01, 0x0b, 0x91, 0x71, 0x02, 0x56, 0x51, 0x40, 0x00, 0xff,
            ],
            // TP-UDL past the end.
            &[
                0x19, 0x01, 0x6a, 0x00, 0x02, 0x00, 0x07, 0x91, 0x21, 0x60, 0x13, 0x03, 0x00, 0xf4,
                0x5e, 0x41, 0x01, 0x0b, 0x91, 0x71, 0x02, 0x56, 0x51, 0x40, 0xf4, 0x00, 0x04, 0xff,
            ],
        ];
        for bytes in cases {
            // The assertion here is the absence of a panic — reaching the next
            // line at all is the pass condition. Do not "strengthen" this into
            // `assert!(x.is_none() || x.is_some())`, which is a tautology.
            let _ = parse_mo(bytes);
            let _ = parse_reply(bytes);
        }
    }

    #[test]
    fn forged_lengths_that_cannot_succeed_return_none() {
        // Where the correct answer is knowable, assert it rather than only
        // asserting no panic.
        for bytes in [FORGED_CP_LEN, FORGED_RP_DA_LEN] {
            assert!(parse_mo(bytes).is_none(), "{bytes:02x?} should not parse");
        }
    }

    #[test]
    fn mutated_bytes_never_panic() {
        // Deterministic xorshift so a failure is reproducible and CI cannot
        // flake. The workspace has no fuzz target and no proptest; the
        // test_fuzz_crash_* cases in diag/diaglog/mod.rs are the precedent —
        // findings land as plain regression tests.
        let base = MO.to_vec();
        let mut state: u32 = 0x1234_5678;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..5000 {
            let mut b = base.clone();
            let n = (next() as usize) % 8 + 1;
            for _ in 0..n {
                let i = (next() as usize) % b.len();
                b[i] = (next() & 0xff) as u8;
            }
            let _ = parse_mo(&b);
            let _ = parse_reply(&b);
        }
    }
}
