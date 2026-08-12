//! Facts about what a capture contained.
//!
//! Analyzers judge; this describes. Nothing here emits an event or gates a
//! warning — its whole job is to let a green report say *what it checked*, so
//! "found nothing" can be told apart from "had nothing to check".

use std::collections::BTreeMap;

use chrono::{DateTime, FixedOffset};
use pycrate_rs::nas::NASMessage;
use pycrate_rs::nas::emm::EMMMessage;
use serde::Serialize;
use telcom_parser::lte_rrc::{
    BCCH_DL_SCH_Message, BCCH_DL_SCH_MessageType, BCCH_DL_SCH_MessageType_c1, DL_DCCH_Message,
    DL_DCCH_MessageType, DL_DCCH_MessageType_c1, SystemInformationBlockType1,
};

use super::information_element::{InformationElement, LteInformationElement};

pub const SIB1: &str = "SystemInformationBlockType1";
/// The SI container carrying SIB2 and up. `priority_2g_downgrade` reads its
/// SIB3/5/6/7 entries.
pub const SYSTEM_INFORMATION: &str = "SystemInformation";
pub const PAGING: &str = "Paging";
pub const SECURITY_MODE_COMMAND: &str = "SecurityModeCommand";
pub const RRC_CONNECTION_RECONFIGURATION: &str = "RRCConnectionReconfiguration";
pub const RRC_CONNECTION_REQUEST: &str = "RRCConnectionRequest";
pub const RRC_CONNECTION_RELEASE: &str = "RRCConnectionRelease";
/// Every uplink DCCH message, not broken out per type. Deliberately neutral:
/// this layer describes, and naming the bucket after one of its members
/// (it used to be `MeasurementReport`) misdescribes the other four fifths.
pub const UPLINK_DCCH: &str = "Uplink DCCH";
pub const NAS_MESSAGE: &str = "NAS";
pub const PHY_TIMING: &str = "LtePhyTiming";
/// Histogram bucket for RRC nothing inspects. No analyzer may declare it as an
/// input — a catch-all that grows with unrelated traffic reads as coverage the
/// analyzer does not have. See `analyzer::tests::no_analyzer_declares_the_catch_all`.
pub const OTHER_RRC: &str = "Other RRC";

/// Every label `classify` can emit. Used to catch drift between the analyzers'
/// declared inputs and what the accumulator actually records.
pub const ALL_LABELS: &[&str] = &[
    SIB1,
    SYSTEM_INFORMATION,
    PAGING,
    SECURITY_MODE_COMMAND,
    RRC_CONNECTION_RECONFIGURATION,
    RRC_CONNECTION_REQUEST,
    RRC_CONNECTION_RELEASE,
    UPLINK_DCCH,
    NAS_MESSAGE,
    PHY_TIMING,
    OTHER_RRC,
];

/// The facts an [`InformationElement`] cannot carry on its own.
///
/// `InformationElement::try_from` reads only the GSMTAP payload and type, so
/// timestamp, frequency and NAS direction are all gone by the time an analyzer
/// or the summary sees one.
pub struct ObservationContext {
    pub timestamp: DateTime<FixedOffset>,
    /// Unmasked EARFCN from the diag packet. See `gsmtap::parser::observation_metadata`.
    pub earfcn: Option<u32>,
    /// Uplink where the log body knows it. `None` for RRC, whose direction is
    /// recoverable from the channel instead.
    pub uplink: Option<bool>,
}

/// Maximum cells retained. 256 rows is ~30 KB serialized, rewritten every 30 s.
///
// ponytail: first-N with an overflow counter. Upgrade to LRU by `last_seen` if
// long drives make the early cells the uninteresting ones.
const MAX_CELLS: usize = 256;

/// Maximum MO SMS attempts retained. Same cap and same first-N-plus-counter
/// shape as `MAX_CELLS`; SMS attempts are rare enough that a real capture
/// should never come close.
const MAX_MO_SMS: usize = 256;

#[derive(Serialize, Debug)]
pub struct CellObservation {
    /// Unmasked. See `gsmtap::parser::observation_metadata`.
    pub arfcn: Option<u32>,
    /// Every PLMN the cell advertises. AT&T cells carry both 310-410 and
    /// 313-100 (FirstNet) in one SIB1.
    pub plmns: Vec<String>,
    pub tac: u16,
    /// 28-bit ECI. eNodeB is `eci >> 8`, cell is `eci & 0xff`.
    pub eci: u32,
    pub band: Option<u8>,
    /// A change here means the cell's SIBs changed. 3GPP provides this field
    /// for exactly that purpose, which is what makes the dedup safe.
    pub info_value_tag: u8,
    pub first_seen: DateTime<FixedOffset>,
    pub last_seen: DateTime<FixedOffset>,
    pub sib1_count: u64,
}

/// The network's answer to an MO SMS, decoded from RP-ACK / RP-ERROR.
#[derive(Serialize, Debug, Clone, Copy)]
pub enum SmsOutcome {
    Ack,
    Error { cause: u8, text: &'static str },
}

/// A device-originated SMS attempt and, once seen, the network's reply.
///
/// A row exists only for a CP-DATA carrying RP-DATA (see `is_mo_sms`), but
/// within that, one is recorded even when the TPDU doesn't parse — that an MO
/// SMS happened is the fact worth keeping. See `sms::parse_mo`.
#[derive(Serialize, Debug)]
pub struct MoSms {
    pub timestamp: DateTime<FixedOffset>,
    pub smsc: Option<String>,
    pub destination: Option<String>,
    pub user_data_len: Option<u8>,
    pub rp_ref: u8,
    /// `None` means no reply was seen before the capture ended.
    pub outcome: Option<SmsOutcome>,
}

#[derive(Serialize, Default, Debug)]
pub struct CaptureSummary {
    /// Every message kind seen, by stable human label.
    ///
    /// Sparse: a kind never observed has no entry, so this cannot render a
    /// zero. Anything that must show an absence uses the direction totals or
    /// the analyzer `inputs()` join instead.
    pub messages: BTreeMap<&'static str, u64>,
    pub uplink_messages: u64,
    pub downlink_messages: u64,
    pub unknown_direction_messages: u64,
    pub cells: Vec<CellObservation>,
    /// Observations discarded after the cap — NOT distinct cells. Past the cap
    /// the same unrepresented cell increments this on every sighting, and SIB1
    /// repeats thousands of times per capture.
    pub cell_observations_dropped: u64,
    pub mo_sms: Vec<MoSms>,
    /// Each MO SMS is a distinct event, so unlike the cell counter this really
    /// does count dropped entries.
    pub mo_sms_dropped: u64,
}

impl CaptureSummary {
    pub fn observe(&mut self, ie: &InformationElement, ctx: &ObservationContext) {
        let (label, uplink) = classify(ie);
        *self.messages.entry(label).or_insert(0) += 1;
        // LtePhyTiming is an L1 diagnostic, not an over-the-air message (see
        // information_element.rs), so it belongs in none of the three totals —
        // counting it as uplink swamped the real uplink count by 15x. Its
        // histogram entry is the honest place to report it.
        if !matches!(ie, InformationElement::LtePhyTiming(_)) {
            // RRC knows its own direction from the channel; NAS only from the log
            // body, which reaches us through the context.
            match uplink.or(ctx.uplink) {
                Some(true) => self.uplink_messages += 1,
                Some(false) => self.downlink_messages += 1,
                None => self.unknown_direction_messages += 1,
            }
        }
        // classify() only returns a label; reaching the SIB1 payload itself
        // means matching the same chain again. See incomplete_sib.rs for the
        // same destructuring.
        if label == SIB1
            && let InformationElement::LTE(lte) = ie
            && let LteInformationElement::BcchDlSch(msg) = &**lte
            && let BCCH_DL_SCH_MessageType::C1(c1) = &msg.message
            && let BCCH_DL_SCH_MessageType_c1::SystemInformationBlockType1(sib1) = c1
        {
            self.record_cell(sib1, ctx);
        }
        // Same reasoning: classify() only returns NAS_MESSAGE, reaching the SMS
        // bytes means matching the same chain again. See
        // imsi_requested.rs:206-240 for the same destructuring.
        if label == NAS_MESSAGE
            && let InformationElement::LTE(lte) = ie
            && let LteInformationElement::NAS(msg) = &**lte
        {
            match msg {
                NASMessage::EMMMessage(EMMMessage::EMMULNASTransport(t)) => {
                    let container = &t.nas_container.inner.buf;
                    if is_mo_sms(container) {
                        self.record_mo_sms(container, ctx);
                    }
                }
                NASMessage::EMMMessage(EMMMessage::EMMDLNASTransport(t)) => {
                    let container = &t.nas_container.inner.buf;
                    if is_sms_container(container) {
                        self.record_sms_reply(container);
                    }
                }
                _ => {}
            }
        }
    }

    fn record_cell(&mut self, sib1: &SystemInformationBlockType1, ctx: &ObservationContext) {
        let info = &sib1.cell_access_related_info;
        let plmns = crate::analysis::util::format_plmn_list(&info.plmn_identity_list);
        let eci = bits_to_u32(info.cell_identity.0.iter().map(|b| *b));
        let tac = bits_to_u32(info.tracking_area_code.0.iter().map(|b| *b)) as u16;
        // An ECI is only unique within a PLMN, so the key is the ECGI plus the
        // carrier. Reordering the advertised list yields a second row rather than
        // a silent merge, which is the safe direction to fail. Compared as
        // `Option<&String>` rather than against a defaulted-empty primary so an
        // empty list (a malformed SIB1 — TS 36.331 requires SIZE(1..6), but this
        // tool's threat model is exactly malformed/adversarial broadcasts)
        // dedups against itself instead of adding a new row every sighting.
        // ponytail: O(n) scan, n <= 256. Index by key if profiling ever says so.
        if let Some(existing) = self
            .cells
            .iter_mut()
            .find(|c| c.eci == eci && c.arfcn == ctx.earfcn && c.plmns.first() == plmns.first())
        {
            existing.last_seen = ctx.timestamp;
            existing.sib1_count += 1;
            existing.info_value_tag = sib1.system_info_value_tag.0;
            // Everything outside the key is refreshed too: a cell that keeps
            // its ECGI and carrier but swaps TAC, band or secondary PLMNs is
            // exactly the anomaly this table exists to surface, and a stale row
            // would hide it. `first_seen` is the one field that must not move.
            existing.tac = tac;
            existing.band = Some(sib1.freq_band_indicator.0);
            existing.plmns = plmns;
            return;
        }
        if self.cells.len() >= MAX_CELLS {
            self.cell_observations_dropped += 1;
            return;
        }
        self.cells.push(CellObservation {
            arfcn: ctx.earfcn,
            plmns,
            tac,
            eci,
            // ponytail: freqBandIndicator 64 means "see multiBandInfoList-v9e0"
            // and is recorded raw. Resolve the extension if the band column
            // ever needs to be exact for band 66/71 cells.
            band: Some(sib1.freq_band_indicator.0),
            info_value_tag: sib1.system_info_value_tag.0,
            first_seen: ctx.timestamp,
            last_seen: ctx.timestamp,
            sib1_count: 1,
        });
    }

    fn record_mo_sms(&mut self, container: &[u8], ctx: &ObservationContext) {
        if self.mo_sms.len() >= MAX_MO_SMS {
            self.mo_sms_dropped += 1;
            return;
        }
        let parsed = super::sms::parse_mo(container);
        self.mo_sms.push(MoSms {
            timestamp: ctx.timestamp,
            smsc: parsed.as_ref().and_then(|a| a.smsc.clone()),
            destination: parsed.as_ref().and_then(|a| a.destination.clone()),
            user_data_len: parsed.as_ref().and_then(|a| a.user_data_len),
            // Octet 5 is the RP-MR, and `is_mo_sms` has already confirmed the
            // CP/RP header, so the reference is knowable even when the TPDU
            // past it is junk. Defaulting a junk row to 0 would let a genuine
            // reference-0 reply bind to the wrong attempt.
            rp_ref: parsed
                .as_ref()
                .map(|a| a.rp_ref)
                .or_else(|| container.get(4).copied())
                .unwrap_or(0),
            outcome: None,
        });
    }

    fn record_sms_reply(&mut self, container: &[u8]) {
        let Some(reply) = super::sms::parse_reply(container) else {
            return;
        };
        let (rp_ref, outcome) = match reply {
            super::sms::SmsReply::Ack { rp_ref } => (rp_ref, SmsOutcome::Ack),
            super::sms::SmsReply::Error { rp_ref, cause } => (
                rp_ref,
                SmsOutcome::Error {
                    cause,
                    text: super::sms::rp_cause_text(cause),
                },
            ),
        };
        // Most recent unmatched attempt with this reference. rp_ref is 8 bits and
        // wraps, so a map keyed on it would overwrite a pending attempt.
        if let Some(pending) = self
            .mo_sms
            .iter_mut()
            .rev()
            .find(|s| s.rp_ref == rp_ref && s.outcome.is_none())
        {
            pending.outcome = Some(outcome);
        }
    }
}

// Takes an iterator rather than naming `bitvec::vec::BitVec` directly, so
// `lib` doesn't need `bitvec` as a dependency of its own — `telcom-parser`
// doesn't re-export it, and this fork keeps changes upstream-PR-shaped.
fn bits_to_u32(bits: impl Iterator<Item = bool>) -> u32 {
    bits.fold(0u32, |acc, b| (acc << 1) | (b as u32))
}

/// True if `container`'s first byte declares protocol discriminator SMS
/// (0x09) in its low nibble, per 3GPP TS 24.007 §11.2.3.1. Not every EMM
/// UL/DL NAS transport carries SMS — this is the guard that keeps other
/// generic NAS transports out. Necessary but not sufficient on the uplink,
/// where a *sent* message needs the stronger test in `is_mo_sms`.
fn is_sms_container(container: &[u8]) -> bool {
    container.first().is_some_and(|b| b & 0x0f == 0x09)
}

/// True if `container` is a CP-DATA carrying RP-DATA (MS to Network) with at
/// least its RP reference present — the only shape that is a *sent* SMS.
///
/// The protocol discriminator alone is not enough. Per TS 24.301 §8.2.30 the
/// same container also carries CP-ACK and CP-ERROR, and per TS 24.011 the MS
/// must CP-ACK every network CP-DATA and answer a delivered message with an
/// uplink RP-ACK. Gating on the discriminator alone made *receiving* a text
/// report as two sent ones, under a heading that says "Messages your device
/// sent". Octet 2 is the CP message type and octet 4 the RP message type, the
/// CP-user-data length sitting between them.
fn is_mo_sms(container: &[u8]) -> bool {
    is_sms_container(container)
        && container.get(1) == Some(&0x01) // CP-DATA
        && container.get(3) == Some(&0x00) // RP-DATA (MS to Network)
        && container.len() > 4 // RP-MR present
}

/// Returns a stable label and, where the channel implies it, the direction.
///
/// The direction is only read for over-the-air messages: see `observe`, which
/// keeps `LtePhyTiming` out of the tallies entirely.
fn classify(ie: &InformationElement) -> (&'static str, Option<bool>) {
    let lte = match ie {
        InformationElement::LTE(lte) => &**lte,
        InformationElement::LtePhyTiming(_) => return (PHY_TIMING, None),
        _ => return (OTHER_RRC, None),
    };
    match lte {
        LteInformationElement::NAS(_) => (NAS_MESSAGE, None),
        LteInformationElement::PCCH(_) => (PAGING, Some(false)),
        LteInformationElement::UlCcch(_) => (RRC_CONNECTION_REQUEST, Some(true)),
        LteInformationElement::UlDcch(_) => (UPLINK_DCCH, Some(true)),
        LteInformationElement::DlDcch(msg) => (dl_dcch_label(msg), Some(false)),
        LteInformationElement::BcchDlSch(msg) => (bcch_label(msg), Some(false)),
        // Unlabelled but unambiguously network-to-device: the channel alone
        // settles the direction even where the message type isn't broken out.
        LteInformationElement::DlCcch(_)
        | LteInformationElement::BcchBch(_)
        | LteInformationElement::BcchBchMbms(_)
        | LteInformationElement::MCCH(_)
        | LteInformationElement::ScMcch(_)
        | LteInformationElement::BcchDlSchBr(_)
        | LteInformationElement::BcchDlSchMbms(_) => (OTHER_RRC, Some(false)),
        // Sidelink (SBCCH) is device-to-device, so it is neither.
        _ => (OTHER_RRC, None),
    }
}

fn dl_dcch_label(msg: &DL_DCCH_Message) -> &'static str {
    let DL_DCCH_MessageType::C1(c1) = &msg.message else {
        return OTHER_RRC;
    };
    match c1 {
        DL_DCCH_MessageType_c1::SecurityModeCommand(_) => SECURITY_MODE_COMMAND,
        DL_DCCH_MessageType_c1::RrcConnectionRelease(_) => RRC_CONNECTION_RELEASE,
        DL_DCCH_MessageType_c1::RrcConnectionReconfiguration(_) => RRC_CONNECTION_RECONFIGURATION,
        _ => OTHER_RRC,
    }
}

fn bcch_label(msg: &BCCH_DL_SCH_Message) -> &'static str {
    let BCCH_DL_SCH_MessageType::C1(c1) = &msg.message else {
        return OTHER_RRC;
    };
    match c1 {
        BCCH_DL_SCH_MessageType_c1::SystemInformationBlockType1(_) => SIB1,
        BCCH_DL_SCH_MessageType_c1::SystemInformation(_) => SYSTEM_INFORMATION,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::information_element::LtePhyTiming;
    use telcom_parser::decode;
    use telcom_parser::lte_rrc::{
        CellIdentity, DL_CCCH_Message, FreqBandIndicator, MCC, MCC_MNC_Digit, MNC, PLMN_Identity,
        PLMN_IdentityInfo, PLMN_IdentityInfoCellReservedForOperatorUse, PLMN_IdentityList,
        Q_RxLevMin, SI_Periodicity_r12, SIB_MappingInfo, SchedulingInfo, SchedulingInfoList,
        SystemInformationBlockType1CellAccessRelatedInfo,
        SystemInformationBlockType1CellAccessRelatedInfoCellBarred,
        SystemInformationBlockType1CellAccessRelatedInfoCsg_Indication,
        SystemInformationBlockType1CellAccessRelatedInfoIntraFreqReselection,
        SystemInformationBlockType1CellSelectionInfo, SystemInformationBlockType1Si_WindowLength,
        SystemInformationBlockType1SystemInfoValueTag, TrackingAreaCode, UL_DCCH_Message,
    };

    fn ctx(uplink: Option<bool>) -> ObservationContext {
        ObservationContext {
            timestamp: "2026-08-12T12:58:17.804Z".parse().unwrap(),
            earfcn: Some(2001),
            uplink,
        }
    }

    fn ctx_earfcn(earfcn: u32) -> ObservationContext {
        ObservationContext {
            timestamp: "2026-08-12T12:58:17.804Z".parse().unwrap(),
            earfcn: Some(earfcn),
            uplink: None,
        }
    }

    fn digits(s: &str) -> Vec<MCC_MNC_Digit> {
        s.chars()
            .map(|c| MCC_MNC_Digit(c.to_digit(10).unwrap() as u8))
            .collect()
    }

    fn plmn_info(mcc: &str, mnc: &str) -> PLMN_IdentityInfo {
        PLMN_IdentityInfo {
            plmn_identity: PLMN_Identity {
                mcc: Some(MCC(digits(mcc))),
                mnc: MNC(digits(mnc)),
            },
            cell_reserved_for_operator_use: PLMN_IdentityInfoCellReservedForOperatorUse(1),
        }
    }

    /// Big-endian bit-packs `value`'s low `width` bits, matching how
    /// `bits_to_u32` folds them back — inverse of that function, for building
    /// fixtures rather than reading real captures.
    ///
    /// Generic and `Extend`-based, rather than naming `bitvec::vec::BitVec`
    /// directly, so this crate doesn't need `bitvec` as its own dependency —
    /// `T` is inferred from the `TrackingAreaCode`/`CellIdentity` constructor
    /// at each call site. See the `bits_to_u32` doc comment.
    fn bits_from_u32<T: Default + Extend<bool>>(value: u32, width: usize) -> T {
        let mut bits = T::default();
        bits.extend((0..width).rev().map(|i| (value >> i) & 1 == 1));
        bits
    }

    /// Builds a SIB1 `InformationElement` advertising one or more PLMNs.
    /// Every field outside `plmn_identity_list`, `tracking_area_code`,
    /// `cell_identity` and `system_info_value_tag` is a fixed placeholder —
    /// `record_cell` doesn't read them.
    fn sib1_ie_multi(
        plmns: &[(&str, &str)],
        tac: u16,
        eci: u32,
        value_tag: u8,
    ) -> InformationElement {
        let sib1 = SystemInformationBlockType1 {
            cell_access_related_info: SystemInformationBlockType1CellAccessRelatedInfo {
                plmn_identity_list: PLMN_IdentityList(
                    plmns.iter().map(|(mcc, mnc)| plmn_info(mcc, mnc)).collect(),
                ),
                tracking_area_code: TrackingAreaCode(bits_from_u32(tac as u32, 16)),
                cell_identity: CellIdentity(bits_from_u32(eci, 28)),
                cell_barred: SystemInformationBlockType1CellAccessRelatedInfoCellBarred(
                    SystemInformationBlockType1CellAccessRelatedInfoCellBarred::NOT_BARRED,
                ),
                intra_freq_reselection:
                    SystemInformationBlockType1CellAccessRelatedInfoIntraFreqReselection(
                        SystemInformationBlockType1CellAccessRelatedInfoIntraFreqReselection::ALLOWED,
                    ),
                csg_indication: SystemInformationBlockType1CellAccessRelatedInfoCsg_Indication(
                    false,
                ),
                csg_identity: None,
            },
            cell_selection_info: SystemInformationBlockType1CellSelectionInfo {
                q_rx_lev_min: Q_RxLevMin(0),
                q_rx_lev_min_offset: None,
            },
            p_max: None,
            freq_band_indicator: FreqBandIndicator(1),
            scheduling_info_list: SchedulingInfoList(vec![SchedulingInfo {
                si_periodicity: SI_Periodicity_r12(SI_Periodicity_r12::RF8),
                sib_mapping_info: SIB_MappingInfo(vec![]),
            }]),
            tdd_config: None,
            si_window_length: SystemInformationBlockType1Si_WindowLength(
                SystemInformationBlockType1Si_WindowLength::MS1,
            ),
            system_info_value_tag: SystemInformationBlockType1SystemInfoValueTag(value_tag),
            non_critical_extension: None,
        };
        let msg = BCCH_DL_SCH_Message {
            message: BCCH_DL_SCH_MessageType::C1(
                BCCH_DL_SCH_MessageType_c1::SystemInformationBlockType1(sib1),
            ),
        };
        InformationElement::LTE(Box::new(LteInformationElement::BcchDlSch(msg)))
    }

    fn sib1_ie(mcc: &str, mnc: &str, tac: u16, eci: u32, value_tag: u8) -> InformationElement {
        sib1_ie_multi(&[(mcc, mnc)], tac, eci, value_tag)
    }

    /// DL_DCCH SecurityModeCommand, byte-for-byte from a real capture: frame 6 of
    /// `1786539497-full.pcapng`'s GSMTAP payload (`tshark -r
    /// 1786539497-full.pcapng -Y 'frame.number==6' -T fields -e data.data`,
    /// after stripping the IP/UDP/GSMTAP headers ahead of the RRC PDU).
    fn security_mode_command_ie() -> InformationElement {
        let msg: DL_DCCH_Message = decode(&[0x34, 0x02, 0x20]).expect("valid SecurityModeCommand");
        InformationElement::LTE(Box::new(LteInformationElement::DlDcch(Box::new(msg))))
    }

    /// UL_DCCH SecurityModeComplete, frame 7 of the same capture. Any uplink
    /// DCCH message does — they all share the one `UPLINK_DCCH` label.
    fn ul_dcch_ie() -> InformationElement {
        let msg: UL_DCCH_Message = decode(&[0x2c, 0x00]).expect("valid UL_DCCH message");
        InformationElement::LTE(Box::new(LteInformationElement::UlDcch(msg)))
    }

    /// Plain ESM DeactivateEPSBearerContextRequest, frame 17 of the same
    /// capture. Picked over the frame 1 Service Request because that message's
    /// "SecurityHeaderForServiceRequest" framing isn't a `NASMessage::parse`
    /// case this codebase decodes.
    fn nas_ie() -> InformationElement {
        let msg = NASMessage::parse(&[0x62, 0x04, 0xcd, 0x24]).expect("valid NAS ESM message");
        InformationElement::LTE(Box::new(LteInformationElement::NAS(msg)))
    }

    /// Wraps an SMS CP-DATA `container` in an `EMMULNASTransport` NAS message,
    /// the same as `record_mo_sms` expects to unwrap. `0x07` is security
    /// header NoSecurity / protocol discriminator EMM; `0x63` is EMM message
    /// type UplinkNASTransport (3GPP TS 24.301 Table 9.8.1).
    fn nas_ul_transport(container: impl AsRef<[u8]>) -> InformationElement {
        let container = container.as_ref();
        let mut bytes = vec![0x07, 0x63, container.len() as u8];
        bytes.extend_from_slice(container);
        let msg = NASMessage::parse(&bytes).expect("valid EMM UL NAS Transport");
        InformationElement::LTE(Box::new(LteInformationElement::NAS(msg)))
    }

    /// Same as `nas_ul_transport`, but `0x62` is EMM message type
    /// DownlinkNASTransport.
    fn nas_dl_transport(container: impl AsRef<[u8]>) -> InformationElement {
        let container = container.as_ref();
        let mut bytes = vec![0x07, 0x62, container.len() as u8];
        bytes.extend_from_slice(container);
        let msg = NASMessage::parse(&bytes).expect("valid EMM DL NAS Transport");
        InformationElement::LTE(Box::new(LteInformationElement::NAS(msg)))
    }

    /// Builds a CP-DATA carrying RP-ERROR: msg type 0x05, `rp_ref`, a 1-byte
    /// cause length, and `cause`. `0x09` is CP-DATA's own protocol
    /// discriminator/TI byte, discriminator SMS in the low nibble.
    fn reply_err(rp_ref: u8, cause: u8) -> Vec<u8> {
        vec![0x09, 0x01, 0x04, 0x05, rp_ref, 0x01, cause]
    }

    /// Builds a CP-DATA carrying RP-ACK: msg type 0x03 and `rp_ref`.
    fn reply_ack(rp_ref: u8) -> Vec<u8> {
        vec![0x09, 0x01, 0x02, 0x03, rp_ref]
    }

    /// The three real MO SMS attempts from `1786539497-full.pcapng`, frames
    /// 189/266/348 (`tshark -r 1786539497-full.pcapng -Y
    /// 'nas_eps.emm.nas_msg_cont' -T fields -e frame.number -e
    /// nas_eps.emm.nas_msg_cont`). rp_ref 2/3/4 respectively; see
    /// `sms::tests::MO` for the same frame 189 bytes.
    const MO_1: &[u8] = &[
        0x19, 0x01, 0x6a, 0x00, 0x02, 0x00, 0x07, 0x91, 0x21, 0x60, 0x13, 0x03, 0x00, 0xf4, 0x5e,
        0x41, 0x01, 0x0b, 0x91, 0x71, 0x02, 0x56, 0x51, 0x40, 0xf4, 0x00, 0x04, 0x51, 0x70, 0x00,
        0x00, 0x4d, 0x15, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x8e, 0x2a, 0x5f, 0x1c, 0xa6, 0x8d, 0xdb, 0xe0, 0xe1, 0x35, 0x4c, 0x10, 0x89, 0x03,
        0x30, 0x23, 0x82, 0x13, 0x00, 0x00, 0x00, 0x00, 0x04, 0x73, 0x92, 0x19, 0x94, 0x58, 0x4d,
        0x01, 0x01, 0x4e, 0x02, 0x00, 0x01, 0x2f, 0x10, 0xa0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10,
        0xff, 0xff, 0xff, 0xff, 0x89, 0x00, 0x00, 0x10, 0x00, 0x14, 0x08, 0x3a, 0x65, 0x46, 0x10,
        0x81, 0x31, 0x88, 0x08,
    ];

    const MO_2: &[u8] = &[
        0x29, 0x01, 0x6a, 0x00, 0x03, 0x00, 0x07, 0x91, 0x21, 0x60, 0x13, 0x03, 0x00, 0xf4, 0x5e,
        0x41, 0x02, 0x0b, 0x91, 0x71, 0x02, 0x56, 0x51, 0x40, 0xf4, 0x00, 0x04, 0x51, 0x70, 0x00,
        0x00, 0x4d, 0x15, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x8e, 0x2a, 0x5f, 0x1c, 0xa6, 0x8d, 0xdb, 0xe0, 0xe1, 0x35, 0x4c, 0x10, 0x89, 0x03,
        0x30, 0x23, 0x82, 0x13, 0x00, 0x00, 0x00, 0x00, 0x04, 0x73, 0x92, 0x19, 0x94, 0x58, 0x4d,
        0x01, 0x01, 0x4e, 0x02, 0x00, 0x01, 0x2f, 0x10, 0xa0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10,
        0xff, 0xff, 0xff, 0xff, 0x89, 0x00, 0x00, 0x10, 0x00, 0x14, 0x08, 0x3a, 0x65, 0x46, 0x10,
        0x81, 0x31, 0x88, 0x08,
    ];

    const MO_3: &[u8] = &[
        0x39, 0x01, 0x6a, 0x00, 0x04, 0x00, 0x07, 0x91, 0x21, 0x60, 0x13, 0x03, 0x00, 0xf4, 0x5e,
        0x41, 0x03, 0x0b, 0x91, 0x71, 0x02, 0x56, 0x51, 0x40, 0xf4, 0x00, 0x04, 0x51, 0x70, 0x00,
        0x00, 0x4d, 0x15, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x8e, 0x2a, 0x5f, 0x1c, 0xa6, 0x8d, 0xdb, 0xe0, 0xe1, 0x35, 0x4c, 0x10, 0x89, 0x03,
        0x30, 0x23, 0x82, 0x13, 0x00, 0x00, 0x00, 0x00, 0x04, 0x73, 0x92, 0x19, 0x94, 0x58, 0x4d,
        0x01, 0x01, 0x4e, 0x02, 0x00, 0x01, 0x2f, 0x10, 0xa0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10,
        0xff, 0xff, 0xff, 0xff, 0x89, 0x00, 0x00, 0x10, 0x00, 0x14, 0x08, 0x3a, 0x65, 0x46, 0x10,
        0x81, 0x31, 0x88, 0x08,
    ];

    /// `MO_1` with byte index 4 (the rp_ref) forced to 7, so all three replies
    /// in `reply_matches_most_recent_unmatched_attempt` share one reference.
    const MO_REF7: &[u8] = &[
        0x19, 0x01, 0x6a, 0x00, 0x07, 0x00, 0x07, 0x91, 0x21, 0x60, 0x13, 0x03, 0x00, 0xf4, 0x5e,
        0x41, 0x01, 0x0b, 0x91, 0x71, 0x02, 0x56, 0x51, 0x40, 0xf4, 0x00, 0x04, 0x51, 0x70, 0x00,
        0x00, 0x4d, 0x15, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x8e, 0x2a, 0x5f, 0x1c, 0xa6, 0x8d, 0xdb, 0xe0, 0xe1, 0x35, 0x4c, 0x10, 0x89, 0x03,
        0x30, 0x23, 0x82, 0x13, 0x00, 0x00, 0x00, 0x00, 0x04, 0x73, 0x92, 0x19, 0x94, 0x58, 0x4d,
        0x01, 0x01, 0x4e, 0x02, 0x00, 0x01, 0x2f, 0x10, 0xa0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10,
        0xff, 0xff, 0xff, 0xff, 0x89, 0x00, 0x00, 0x10, 0x00, 0x14, 0x08, 0x3a, 0x65, 0x46, 0x10,
        0x81, 0x31, 0x88, 0x08,
    ];

    /// The RP-ERROR replies to MO_1/MO_2/MO_3, cause 50 "Requested facility
    /// not subscribed" — frames 196/274/356 of the same capture.
    const REPLY_1: &[u8] = &[0x99, 0x01, 0x04, 0x05, 0x02, 0x01, 0x32];
    const REPLY_2: &[u8] = &[0xa9, 0x01, 0x04, 0x05, 0x03, 0x01, 0x32];
    const REPLY_3: &[u8] = &[0xb9, 0x01, 0x04, 0x05, 0x04, 0x01, 0x32];

    /// The uplink CP-ACK for the network's CP-DATA — frames 197/275/357 of the
    /// same capture, one per real attempt. Shares the SMS protocol
    /// discriminator with a real MO SMS and carries nothing else.
    const CP_ACK: &[u8] = &[0x19, 0x04];

    #[test]
    fn counts_message_kinds() {
        let mut s = CaptureSummary::default();
        s.observe(&security_mode_command_ie(), &ctx(Some(false)));
        s.observe(&security_mode_command_ie(), &ctx(Some(false)));
        assert_eq!(s.messages.get(SECURITY_MODE_COMMAND), Some(&2));
    }

    #[test]
    fn unobserved_kinds_are_absent_not_zero() {
        let s = CaptureSummary::default();
        assert_eq!(s.messages.get(SECURITY_MODE_COMMAND), None);
    }

    #[test]
    fn direction_totals_are_always_present() {
        // The 08-11 capture had zero uplink across 58 minutes. That has to be
        // reportable as a zero, which a sparse map cannot do.
        let s = CaptureSummary::default();
        assert_eq!(s.uplink_messages, 0);
        assert_eq!(s.downlink_messages, 0);
    }

    #[test]
    fn direction_counted_from_context_then_channel() {
        let mut s = CaptureSummary::default();
        s.observe(&ul_dcch_ie(), &ctx(None)); // RRC: direction from channel
        s.observe(&security_mode_command_ie(), &ctx(None)); // DL_DCCH
        s.observe(&nas_ie(), &ctx(Some(true))); // NAS: direction from context
        assert_eq!(s.uplink_messages, 2);
        assert_eq!(s.downlink_messages, 1);
        assert_eq!(s.unknown_direction_messages, 0);
    }

    #[test]
    fn repeated_sib1_collapses_to_one_row() {
        // 3,419 SIB1s in the 08-11 capture were 29 distinct cells. The rest are
        // byte-identical re-reads.
        let mut s = CaptureSummary::default();
        for _ in 0..3 {
            s.observe(
                &sib1_ie("310", "260", 0x787b, 0x44e2701, 21),
                &ctx_earfcn(2001),
            );
        }
        assert_eq!(s.cells.len(), 1);
        assert_eq!(s.cells[0].sib1_count, 3);
        assert_eq!(s.cells[0].plmns, vec!["310-260"]);
        assert_eq!(s.cells[0].eci, 0x44e2701);
    }

    #[test]
    fn changed_value_tag_updates_in_place() {
        let mut s = CaptureSummary::default();
        s.observe(
            &sib1_ie("310", "260", 0x787b, 0x44e2701, 21),
            &ctx_earfcn(2001),
        );
        s.observe(
            &sib1_ie("310", "260", 0x787b, 0x44e2701, 22),
            &ctx_earfcn(2001),
        );
        assert_eq!(s.cells.len(), 1);
        assert_eq!(s.cells[0].info_value_tag, 22);
        assert_eq!(s.cells[0].sib1_count, 2);
    }

    #[test]
    fn same_eci_on_two_carriers_is_two_rows() {
        // 44e27010 appeared on both EARFCN 2001 and 951 on 08-11.
        let mut s = CaptureSummary::default();
        s.observe(
            &sib1_ie("310", "260", 0x787b, 0x44e2701, 21),
            &ctx_earfcn(2001),
        );
        s.observe(
            &sib1_ie("310", "260", 0x787b, 0x44e2701, 21),
            &ctx_earfcn(951),
        );
        assert_eq!(s.cells.len(), 2);
    }

    #[test]
    fn cross_plmn_collision_is_two_rows() {
        // An ECI is only unique within a PLMN; the global identity is the ECGI.
        let mut s = CaptureSummary::default();
        s.observe(
            &sib1_ie("310", "260", 0x787b, 0x44e2701, 21),
            &ctx_earfcn(2001),
        );
        s.observe(
            &sib1_ie("311", "480", 0x8905, 0x44e2701, 21),
            &ctx_earfcn(2001),
        );
        assert_eq!(s.cells.len(), 2);
    }

    #[test]
    fn multi_plmn_cell_keeps_all_plmns() {
        let mut s = CaptureSummary::default();
        s.observe(
            &sib1_ie_multi(&[("310", "410"), ("313", "100")], 0x700d, 0xc864001, 3),
            &ctx_earfcn(2100),
        );
        assert_eq!(s.cells[0].plmns, vec!["310-410", "313-100"]);
    }

    #[test]
    fn empty_plmn_list_dedups_against_itself() {
        // TS 36.331 requires plmn-IdentityList SIZE(1..6), so a spec-compliant
        // SIB1 can't produce this — but this tool's threat model is exactly
        // malformed and adversarial broadcasts, so a cell that omits its PLMN
        // list must still collapse to one row rather than growing one per
        // sighting.
        let mut s = CaptureSummary::default();
        s.observe(
            &sib1_ie_multi(&[], 0x787b, 0x44e2701, 21),
            &ctx_earfcn(2001),
        );
        s.observe(
            &sib1_ie_multi(&[], 0x787b, 0x44e2701, 21),
            &ctx_earfcn(2001),
        );
        assert_eq!(s.cells.len(), 1);
        assert_eq!(s.cells[0].sib1_count, 2);
    }

    #[test]
    fn cells_cap_at_256_and_count_observations() {
        let mut s = CaptureSummary::default();
        for i in 0..300u32 {
            s.observe(&sib1_ie("310", "260", 0x787b, i, 1), &ctx_earfcn(2001));
        }
        assert_eq!(s.cells.len(), 256);
        assert_eq!(s.cell_observations_dropped, 44);
    }

    #[test]
    fn overflow_counter_counts_observations_not_cells() {
        // One unrepresented cell seen many times increments the counter each time.
        // The field name and the UI copy both say "observations" for this reason.
        let mut s = CaptureSummary::default();
        for i in 0..256u32 {
            s.observe(&sib1_ie("310", "260", 0x787b, i, 1), &ctx_earfcn(2001));
        }
        for _ in 0..1000 {
            s.observe(&sib1_ie("310", "260", 0x787b, 9999, 1), &ctx_earfcn(2001));
        }
        assert_eq!(s.cells.len(), 256);
        assert_eq!(s.cell_observations_dropped, 1000);
    }

    #[test]
    fn records_all_three_real_attempts() {
        let mut s = CaptureSummary::default();
        for (mo, reply, r) in [(MO_1, REPLY_1, 2), (MO_2, REPLY_2, 3), (MO_3, REPLY_3, 4)] {
            s.observe(&nas_ul_transport(mo), &ctx(Some(true)));
            s.observe(&nas_dl_transport(reply), &ctx(Some(false)));
            // The MS CP-ACKs the network's CP-DATA. Same protocol
            // discriminator, not a sent message.
            s.observe(&nas_ul_transport(CP_ACK), &ctx(Some(true)));
            assert_eq!(s.mo_sms.last().unwrap().rp_ref, r);
        }
        assert_eq!(s.mo_sms.len(), 3);
        for sms in &s.mo_sms {
            assert!(matches!(
                sms.outcome,
                Some(SmsOutcome::Error { cause: 50, .. })
            ));
            assert_eq!(sms.destination.as_deref(), Some("+17206515044"));
        }
    }

    #[test]
    fn reply_matches_most_recent_unmatched_attempt() {
        // rp_ref is 8 bits and wraps. Three attempts sharing one reference must
        // still produce three distinct outcomes, with none overwritten.
        let mut s = CaptureSummary::default();
        s.observe(&nas_ul_transport(MO_REF7), &ctx(Some(true)));
        s.observe(&nas_dl_transport(reply_err(7, 50)), &ctx(Some(false)));
        s.observe(&nas_ul_transport(MO_REF7), &ctx(Some(true)));
        s.observe(&nas_dl_transport(reply_err(7, 42)), &ctx(Some(false)));
        s.observe(&nas_ul_transport(MO_REF7), &ctx(Some(true)));
        s.observe(&nas_dl_transport(reply_ack(7)), &ctx(Some(false)));

        assert_eq!(s.mo_sms.len(), 3);
        assert!(matches!(
            s.mo_sms[0].outcome,
            Some(SmsOutcome::Error { cause: 50, .. })
        ));
        assert!(matches!(
            s.mo_sms[1].outcome,
            Some(SmsOutcome::Error { cause: 42, .. })
        ));
        assert!(matches!(s.mo_sms[2].outcome, Some(SmsOutcome::Ack)));
    }

    #[test]
    fn reply_with_no_pending_attempt_is_dropped() {
        let mut s = CaptureSummary::default();
        s.observe(&nas_dl_transport(reply_err(9, 50)), &ctx(Some(false)));
        assert!(s.mo_sms.is_empty());
    }

    #[test]
    fn unparseable_mo_still_records_the_attempt() {
        // That an MO SMS happened is the fact worth keeping even when the TPDU
        // inside it is junk. CP-DATA / RP-DATA with an RP-OA length running off
        // the end: enough of a header to know a message was sent, not enough to
        // say to whom. The RP reference is still knowable, and is kept, so a
        // later reply cannot bind to a defaulted zero.
        let mut s = CaptureSummary::default();
        s.observe(
            &nas_ul_transport([0x19, 0x01, 0x04, 0x00, 0x07, 0xff, 0xff]),
            &ctx(Some(true)),
        );
        assert_eq!(s.mo_sms.len(), 1);
        assert_eq!(s.mo_sms[0].destination, None);
        assert_eq!(s.mo_sms[0].rp_ref, 7);
    }

    #[test]
    fn cp_ack_is_not_a_sent_message() {
        // Frames 197/275/357 of the real capture: the MS CP-ACKing the
        // network's CP-DATA. It shares the SMS protocol discriminator with a
        // real attempt, so gating on that alone doubled the count.
        let mut s = CaptureSummary::default();
        s.observe(&nas_ul_transport(CP_ACK), &ctx(Some(true)));
        assert!(s.mo_sms.is_empty());
    }

    #[test]
    fn uplink_rp_ack_is_not_a_sent_message() {
        // The other half of a mobile-*terminated* SMS: the MS returns a
        // delivery report as CP-DATA carrying RP-ACK (MS to Network, 0x02).
        // Only RP-DATA (0x00) is a message this device sent.
        let mut s = CaptureSummary::default();
        s.observe(
            &nas_ul_transport([0x19, 0x01, 0x02, 0x02, 0x05]),
            &ctx(Some(true)),
        );
        assert!(s.mo_sms.is_empty());
    }

    #[test]
    fn phy_timing_is_counted_but_has_no_direction() {
        // An L1 diagnostic is not an over-the-air message. Counting it as
        // uplink made a capture with ~100 real uplink messages report 1,553.
        let mut s = CaptureSummary::default();
        let ie = InformationElement::LtePhyTiming(LtePhyTiming {
            timing_advance: 12,
            ul_sync_established: true,
        });
        s.observe(&ie, &ctx(Some(true)));
        s.observe(&ie, &ctx(None));
        assert_eq!(s.messages.get(PHY_TIMING), Some(&2));
        assert_eq!(s.uplink_messages, 0);
        assert_eq!(s.downlink_messages, 0);
        assert_eq!(s.unknown_direction_messages, 0);
    }

    #[test]
    fn downlink_only_channels_are_not_unknown() {
        // DL-CCCH carries RRCConnectionSetup, which has no label of its own but
        // is unambiguously network-to-device. The real capture reported 9 of
        // these as "unknown direction". Bytes from frame 4 of
        // `1786539497-full.pcapng`, the GSMTAP payload of the first setup.
        let msg: DL_CCCH_Message = decode(&[
            0x70, 0x12, 0x98, 0x13, 0xfd, 0x94, 0x04, 0xbb, 0x70, 0x69, 0x0a, 0xcb, 0x55, 0x50,
            0x86, 0x1f, 0x87, 0x05, 0x82, 0xe8, 0x01, 0x2d, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xa0, 0x10, 0x22, 0x00,
        ])
        .expect("valid DL_CCCH RRCConnectionSetup");
        let ie = InformationElement::LTE(Box::new(LteInformationElement::DlCcch(msg)));
        let mut s = CaptureSummary::default();
        s.observe(&ie, &ctx(None));
        assert_eq!(s.downlink_messages, 1);
        assert_eq!(s.unknown_direction_messages, 0);
    }

    #[test]
    fn cell_row_refreshes_its_non_key_fields() {
        // A cell that keeps its ECGI and carrier but changes TAC is exactly the
        // anomaly this table exists to show, so the row must not go stale.
        let mut s = CaptureSummary::default();
        s.observe(
            &sib1_ie_multi(&[("310", "260")], 0x787b, 0x44e2701, 21),
            &ctx_earfcn(2001),
        );
        s.observe(
            &sib1_ie_multi(&[("310", "260"), ("313", "100")], 0x1234, 0x44e2701, 22),
            &ctx_earfcn(2001),
        );
        assert_eq!(s.cells.len(), 1);
        assert_eq!(s.cells[0].tac, 0x1234);
        assert_eq!(s.cells[0].plmns, vec!["310-260", "313-100"]);
        assert_eq!(s.cells[0].sib1_count, 2);
    }
}
