use crate::diag::Message;
use crate::diag::diaglog::{LogBody, Nas4GMessageDirection, Timestamp};
use crate::gsmtap::mac::mac_subpacket_to_gsmtap;
use crate::gsmtap::{GsmtapHeader, GsmtapMessage, GsmtapType, LteNasSubtype, LteRrcSubtype};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use log::{debug, warn};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GsmtapParserError {
    #[error("Invalid LteRrcOtaMessage ext header version {0}")]
    InvalidLteRrcOtaExtHeaderVersion(u8),
    #[error("Invalid LteRrcOtaMessage header/PDU number combination: {0}/{1}")]
    InvalidLteRrcOtaHeaderPduNum(u8, u8),
    #[error("Invalid LteMacRachResponse packet: {0}")]
    InvalidLteMacRachResponse(String),
}

/// Counts of diag log types the gsmtap sink could not convert, keyed by log
/// code.
///
/// ponytail: one global mutex, updated once per dropped frame. Contention is a
/// non-issue at diag frame rates; if it ever shows up in a profile, shard by
/// log code or switch to per-code atomics.
static DROPPED: OnceLock<Mutex<HashMap<u16, u64>>> = OnceLock::new();

fn dropped_map() -> &'static Mutex<HashMap<u16, u64>> {
    DROPPED.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Records that a frame with this log type was captured but not converted.
pub fn record_dropped_log_type(log_type: u16) {
    let mut map = dropped_map().lock().unwrap();
    *map.entry(log_type).or_insert(0) += 1;
}

/// Returns (log_type, count) for every dropped log type, most frequent first.
///
/// A non-empty result means Rayhunter recorded frames it has no analyzer for.
/// LOG_NR_RRC_OTA_MSG_LOG_C (0xb821) is the notable one: it is in the diag log
/// mask but `log_to_gsmtap` has no arm for it, so 5G frames are captured and
/// dropped. Surfacing the count turns a silent drop into a visible one.
pub fn dropped_log_types() -> Vec<(u16, u64)> {
    let map = dropped_map().lock().unwrap();
    let mut counts: Vec<(u16, u64)> = map.iter().map(|(k, v)| (*k, *v)).collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    counts
}

/// Reads the facts the capture summary needs but GSMTAP cannot carry.
///
/// Call this *before* [`parse`], which consumes the [`Message`].
///
/// GSMTAP v2's header allocates 14 bits to ARFCN plus one bit each for uplink
/// and PCS band, so `parse` masks the EARFCN to `& 0x3FFF`. That is a property
/// of the wire format, not a bug — but it aliases every cell above EARFCN 16383
/// onto a low value (band 66's 67011 becomes 1475), so anything keyed on
/// frequency needs the original.
///
/// Direction is only available here for NAS. RRC direction is recoverable from
/// the channel (`UlCcch`/`UlDcch`), so this returns `None` for it rather than
/// guessing.
pub fn observation_metadata(msg: &Message) -> (Option<u32>, Option<bool>) {
    let Message::Log { body, .. } = msg else {
        return (None, None);
    };
    match body {
        LogBody::LteRrcOtaMessage { packet, .. } => (Some(packet.get_earfcn()), None),
        LogBody::Nas4GMessage { direction, .. } => (
            None,
            Some(matches!(direction, Nas4GMessageDirection::Uplink)),
        ),
        _ => (None, None),
    }
}

pub fn parse(msg: Message) -> Result<Option<(Timestamp, GsmtapMessage)>, GsmtapParserError> {
    if let Message::Log {
        timestamp,
        log_type,
        body,
        ..
    } = msg
    {
        // NOTE: dropped frames are NOT counted here. `parse` is shared by the
        // live analysis pass and by on-demand PCAP conversion, so counting here
        // would re-count the same frame on every PCAP download. The analysis
        // pass counts instead — see analyze_qmdl_message.
        let _ = log_type;
        match log_to_gsmtap(body)? {
            Some(msg) => Ok(Some((timestamp, msg))),
            None => Ok(None),
        }
    } else {
        Ok(None)
    }
}

fn log_to_gsmtap(value: LogBody) -> Result<Option<GsmtapMessage>, GsmtapParserError> {
    match value {
        LogBody::LteRrcOtaMessage {
            ext_header_version,
            packet,
        } => {
            let gsmtap_type = match ext_header_version {
                0x02 | 0x03 | 0x04 | 0x06 | 0x07 | 0x08 | 0x0d | 0x16 => match packet.get_pdu_num()
                {
                    1 => GsmtapType::LteRrc(LteRrcSubtype::BcchBch),
                    2 => GsmtapType::LteRrc(LteRrcSubtype::BcchDlSch),
                    3 => GsmtapType::LteRrc(LteRrcSubtype::MCCH),
                    4 => GsmtapType::LteRrc(LteRrcSubtype::PCCH),
                    5 => GsmtapType::LteRrc(LteRrcSubtype::DlCcch),
                    6 => GsmtapType::LteRrc(LteRrcSubtype::DlDcch),
                    7 => GsmtapType::LteRrc(LteRrcSubtype::UlCcch),
                    8 => GsmtapType::LteRrc(LteRrcSubtype::UlDcch),
                    pdu => {
                        return Err(GsmtapParserError::InvalidLteRrcOtaHeaderPduNum(
                            ext_header_version,
                            pdu,
                        ));
                    }
                },
                0x09 | 0x0c => match packet.get_pdu_num() {
                    8 => GsmtapType::LteRrc(LteRrcSubtype::BcchBch),
                    9 => GsmtapType::LteRrc(LteRrcSubtype::BcchDlSch),
                    10 => GsmtapType::LteRrc(LteRrcSubtype::MCCH),
                    11 => GsmtapType::LteRrc(LteRrcSubtype::PCCH),
                    12 => GsmtapType::LteRrc(LteRrcSubtype::DlCcch),
                    13 => GsmtapType::LteRrc(LteRrcSubtype::DlDcch),
                    14 => GsmtapType::LteRrc(LteRrcSubtype::UlCcch),
                    15 => GsmtapType::LteRrc(LteRrcSubtype::UlDcch),
                    pdu => {
                        return Err(GsmtapParserError::InvalidLteRrcOtaHeaderPduNum(
                            ext_header_version,
                            pdu,
                        ));
                    }
                },
                0x0e..=0x10 => match packet.get_pdu_num() {
                    1 => GsmtapType::LteRrc(LteRrcSubtype::BcchBch),
                    2 => GsmtapType::LteRrc(LteRrcSubtype::BcchDlSch),
                    4 => GsmtapType::LteRrc(LteRrcSubtype::MCCH),
                    5 => GsmtapType::LteRrc(LteRrcSubtype::PCCH),
                    6 => GsmtapType::LteRrc(LteRrcSubtype::DlCcch),
                    7 => GsmtapType::LteRrc(LteRrcSubtype::DlDcch),
                    8 => GsmtapType::LteRrc(LteRrcSubtype::UlCcch),
                    9 => GsmtapType::LteRrc(LteRrcSubtype::UlDcch),
                    pdu => {
                        return Err(GsmtapParserError::InvalidLteRrcOtaHeaderPduNum(
                            ext_header_version,
                            pdu,
                        ));
                    }
                },
                0x13 | 0x1a | 0x1b => match packet.get_pdu_num() {
                    1 => GsmtapType::LteRrc(LteRrcSubtype::BcchBch),
                    3 => GsmtapType::LteRrc(LteRrcSubtype::BcchDlSch),
                    6 => GsmtapType::LteRrc(LteRrcSubtype::MCCH),
                    7 => GsmtapType::LteRrc(LteRrcSubtype::PCCH),
                    8 => GsmtapType::LteRrc(LteRrcSubtype::DlCcch),
                    9 => GsmtapType::LteRrc(LteRrcSubtype::DlDcch),
                    10 => GsmtapType::LteRrc(LteRrcSubtype::UlCcch),
                    11 => GsmtapType::LteRrc(LteRrcSubtype::UlDcch),
                    45 => GsmtapType::LteRrc(LteRrcSubtype::BcchBchNb),
                    46 => GsmtapType::LteRrc(LteRrcSubtype::BcchDlSchNb),
                    47 => GsmtapType::LteRrc(LteRrcSubtype::PcchNb),
                    48 => GsmtapType::LteRrc(LteRrcSubtype::DlCcchNb),
                    49 => GsmtapType::LteRrc(LteRrcSubtype::DlDcchNb),
                    50 => GsmtapType::LteRrc(LteRrcSubtype::UlCcchNb),
                    52 => GsmtapType::LteRrc(LteRrcSubtype::UlDcchNb),
                    pdu => {
                        return Err(GsmtapParserError::InvalidLteRrcOtaHeaderPduNum(
                            ext_header_version,
                            pdu,
                        ));
                    }
                },
                0x14 | 0x18 | 0x19 => match packet.get_pdu_num() {
                    1 => GsmtapType::LteRrc(LteRrcSubtype::BcchBch),
                    2 => GsmtapType::LteRrc(LteRrcSubtype::BcchDlSch),
                    4 => GsmtapType::LteRrc(LteRrcSubtype::MCCH),
                    5 => GsmtapType::LteRrc(LteRrcSubtype::PCCH),
                    6 => GsmtapType::LteRrc(LteRrcSubtype::DlCcch),
                    7 => GsmtapType::LteRrc(LteRrcSubtype::DlDcch),
                    8 => GsmtapType::LteRrc(LteRrcSubtype::UlCcch),
                    9 => GsmtapType::LteRrc(LteRrcSubtype::UlDcch),
                    54 => GsmtapType::LteRrc(LteRrcSubtype::BcchBchNb),
                    55 => GsmtapType::LteRrc(LteRrcSubtype::BcchDlSchNb),
                    56 => GsmtapType::LteRrc(LteRrcSubtype::PcchNb),
                    57 => GsmtapType::LteRrc(LteRrcSubtype::DlCcchNb),
                    58 => GsmtapType::LteRrc(LteRrcSubtype::DlDcchNb),
                    59 => GsmtapType::LteRrc(LteRrcSubtype::UlCcchNb),
                    61 => GsmtapType::LteRrc(LteRrcSubtype::UlDcchNb),
                    pdu => {
                        return Err(GsmtapParserError::InvalidLteRrcOtaHeaderPduNum(
                            ext_header_version,
                            pdu,
                        ));
                    }
                },
                _ => {
                    return Err(GsmtapParserError::InvalidLteRrcOtaExtHeaderVersion(
                        ext_header_version,
                    ));
                }
            };
            let mut header = GsmtapHeader::new(gsmtap_type);
            header.arfcn = (packet.get_earfcn() as u16) & 0x3FFF;
            header.frame_number = packet.get_sfn();
            header.subslot = packet.get_subfn();
            Ok(Some(GsmtapMessage {
                header,
                payload: packet.take_payload(),
            }))
        }
        LogBody::Nas4GMessage { msg, direction, .. } => {
            // currently we only handle "plain" (i.e. non-secure) NAS messages
            let mut header = GsmtapHeader::new(GsmtapType::LteNas(LteNasSubtype::Plain));
            header.uplink = matches!(direction, Nas4GMessageDirection::Uplink);
            Ok(Some(GsmtapMessage {
                header,
                payload: msg,
            }))
        }
        LogBody::LteMacRachResponse { packet } => {
            if packet.subpackets.len() > 1 {
                warn!(
                    "expected 1 MAC subpacket for LogBody::LteMacRachResponse, but got {}! ignoring all but the first",
                    packet.subpackets.len()
                );
            }
            let Some(subpacket) = packet.subpackets.first() else {
                return Err(GsmtapParserError::InvalidLteMacRachResponse(
                    "no subpackets".to_string(),
                ));
            };
            mac_subpacket_to_gsmtap(&subpacket.body).map_err(|err| {
                GsmtapParserError::InvalidLteMacRachResponse(format!(
                    "unable to serialize GSMTAP payload: {err:?}"
                ))
            })
        }
        _ => {
            debug!("gsmtap_sink: ignoring unhandled log type: {value:?}");
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::diaglog::mac;
    use crate::diag::diaglog::rrc::LteRrcOtaPacket;
    use crate::gsmtap::GsmtapType;
    use deku::DekuContainerWrite;

    fn test_timestamp() -> Timestamp {
        Timestamp { ts: 0 }
    }

    fn mac_packet_fixture() -> mac::Packet {
        mac::Packet {
            version: 1,
            num_subpackets: 0,
            subpackets: vec![],
        }
    }

    fn lte_rrc_message_with_earfcn(earfcn: u32) -> Message {
        Message::Log {
            pending_msgs: 0,
            outer_length: 0,
            inner_length: 0,
            log_type: 0xb0c0,
            timestamp: test_timestamp(),
            body: LogBody::LteRrcOtaMessage {
                ext_header_version: 20,
                packet: LteRrcOtaPacket::V8 {
                    rrc_rel_maj: 14,
                    rrc_rel_min: 48,
                    bearer_id: 0,
                    phy_cell_id: 160,
                    earfcn,
                    sfn_subfn: 0,
                    pdu_num: 5,
                    sib_mask: 0,
                    len: 0,
                    packet: vec![],
                },
            },
        }
    }

    fn nas_message(direction: Nas4GMessageDirection) -> Message {
        Message::Log {
            pending_msgs: 0,
            outer_length: 0,
            inner_length: 0,
            log_type: 0xb0e3,
            timestamp: test_timestamp(),
            body: LogBody::Nas4GMessage {
                log_type: 0xb0e3,
                direction,
                ext_header_version: 0,
                rrc_rel: 0,
                rrc_version_minor: 0,
                rrc_version_major: 0,
                msg: vec![],
            },
        }
    }

    #[test]
    fn observation_metadata_returns_unmasked_earfcn() {
        // 67011 is a band 66 EARFCN. GSMTAP masks it to 67011 & 0x3FFF == 1475,
        // which collides with a real band 3 EARFCN. The summary needs the original.
        let msg = lte_rrc_message_with_earfcn(67011);
        let (earfcn, uplink) = observation_metadata(&msg);
        assert_eq!(earfcn, Some(67011));
        assert_eq!(uplink, None); // RRC direction comes from the channel, not here
    }

    #[test]
    fn observation_metadata_returns_nas_direction() {
        let msg = nas_message(Nas4GMessageDirection::Uplink);
        let (earfcn, uplink) = observation_metadata(&msg);
        assert_eq!(earfcn, None);
        assert_eq!(uplink, Some(true));
    }

    #[test]
    fn observation_metadata_is_none_for_other_bodies() {
        let msg = Message::Log {
            pending_msgs: 0,
            outer_length: 0,
            inner_length: 0,
            log_type: 0xb062,
            timestamp: test_timestamp(),
            body: LogBody::LteMacRachResponse {
                packet: mac_packet_fixture(),
            },
        };
        assert_eq!(observation_metadata(&msg), (None, None));
    }

    #[test]
    fn test_arfcn_exceeding_14_bits_does_not_panic() {
        let mut header = GsmtapHeader::new(GsmtapType::LteRrc(LteRrcSubtype::DlDcch));
        // EARFCN 54540 (band 46) exceeds 14-bit max of 16383
        let large_earfcn: u32 = 54540;
        header.arfcn = (large_earfcn as u16) & 0x3FFF;
        let msg = GsmtapMessage {
            header,
            payload: vec![0x00],
        };
        // This would panic before the fix with "bit size of input is larger than bit requested size"
        assert!(msg.to_bytes().is_ok());
    }

    #[test]
    fn test_unhandled_log_types_are_counted() {
        // 0xb821 is LOG_NR_RRC_OTA_MSG_LOG_C. It is in the diag log mask
        // (lib/src/diag_device.rs) but log_to_gsmtap has no arm for it, so it
        // is silently dropped. This counter makes the drop visible instead.
        let before = dropped_log_types()
            .into_iter()
            .find(|(code, _)| *code == 0xb821)
            .map(|(_, count)| count)
            .unwrap_or(0);

        record_dropped_log_type(0xb821);

        let after = dropped_log_types()
            .into_iter()
            .find(|(code, _)| *code == 0xb821)
            .map(|(_, count)| count)
            .expect("0xb821 must appear in the drop counts");
        assert_eq!(after, before + 1);
    }

    #[test]
    fn test_dropped_log_types_is_sorted_by_count_descending() {
        record_dropped_log_type(0xdead);
        record_dropped_log_type(0xbeef);
        record_dropped_log_type(0xbeef);

        let counts = dropped_log_types();
        for pair in counts.windows(2) {
            assert!(
                pair[0].1 >= pair[1].1,
                "drop counts must be sorted descending: {counts:?}",
            );
        }
    }
}
