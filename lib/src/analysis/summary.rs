//! Facts about what a capture contained.
//!
//! Analyzers judge; this describes. Nothing here emits an event or gates a
//! warning — its whole job is to let a green report say *what it checked*, so
//! "found nothing" can be told apart from "had nothing to check".

use std::collections::BTreeMap;

use chrono::{DateTime, FixedOffset};
use serde::Serialize;
use telcom_parser::lte_rrc::{
    BCCH_DL_SCH_Message, BCCH_DL_SCH_MessageType, BCCH_DL_SCH_MessageType_c1, DL_DCCH_Message,
    DL_DCCH_MessageType, DL_DCCH_MessageType_c1, SystemInformationBlockType1,
};

use super::information_element::{InformationElement, LteInformationElement};

pub const SIB1: &str = "SystemInformationBlockType1";
pub const PAGING: &str = "Paging";
pub const SECURITY_MODE_COMMAND: &str = "SecurityModeCommand";
pub const RRC_CONNECTION_REQUEST: &str = "RRCConnectionRequest";
pub const RRC_CONNECTION_RELEASE: &str = "RRCConnectionRelease";
pub const MEASUREMENT_REPORT: &str = "MeasurementReport";
pub const NAS_MESSAGE: &str = "NAS";
pub const PHY_TIMING: &str = "LtePhyTiming";
pub const OTHER_RRC: &str = "Other RRC";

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
}

impl CaptureSummary {
    pub fn observe(&mut self, ie: &InformationElement, ctx: &ObservationContext) {
        let (label, uplink) = classify(ie);
        *self.messages.entry(label).or_insert(0) += 1;
        // RRC knows its own direction from the channel; NAS only from the log
        // body, which reaches us through the context.
        match uplink.or(ctx.uplink) {
            Some(true) => self.uplink_messages += 1,
            Some(false) => self.downlink_messages += 1,
            None => self.unknown_direction_messages += 1,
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
}

// Takes an iterator rather than naming `bitvec::vec::BitVec` directly, so
// `lib` doesn't need `bitvec` as a dependency of its own — `telcom-parser`
// doesn't re-export it, and this fork keeps changes upstream-PR-shaped.
fn bits_to_u32(bits: impl Iterator<Item = bool>) -> u32 {
    bits.fold(0u32, |acc, b| (acc << 1) | (b as u32))
}

/// Returns a stable label and, where the channel implies it, the direction.
fn classify(ie: &InformationElement) -> (&'static str, Option<bool>) {
    let lte = match ie {
        InformationElement::LTE(lte) => &**lte,
        InformationElement::LtePhyTiming(_) => return (PHY_TIMING, Some(true)),
        _ => return (OTHER_RRC, None),
    };
    match lte {
        LteInformationElement::NAS(_) => (NAS_MESSAGE, None),
        LteInformationElement::PCCH(_) => (PAGING, Some(false)),
        LteInformationElement::UlCcch(_) => (RRC_CONNECTION_REQUEST, Some(true)),
        // ponytail: uplink DCCH is labelled by its commonest member rather than
        // broken out per message type. Split the match if an analyzer ever declares
        // a more specific uplink input.
        LteInformationElement::UlDcch(_) => (MEASUREMENT_REPORT, Some(true)),
        LteInformationElement::DlDcch(msg) => (dl_dcch_label(msg), Some(false)),
        LteInformationElement::BcchDlSch(msg) => (bcch_label(msg), Some(false)),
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
        _ => OTHER_RRC,
    }
}

fn bcch_label(msg: &BCCH_DL_SCH_Message) -> &'static str {
    let BCCH_DL_SCH_MessageType::C1(c1) = &msg.message else {
        return OTHER_RRC;
    };
    match c1 {
        BCCH_DL_SCH_MessageType_c1::SystemInformationBlockType1(_) => SIB1,
        _ => OTHER_RRC,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pycrate_rs::nas::NASMessage;
    use telcom_parser::decode;
    use telcom_parser::lte_rrc::{
        CellIdentity, FreqBandIndicator, MCC, MCC_MNC_Digit, MNC, PLMN_Identity, PLMN_IdentityInfo,
        PLMN_IdentityInfoCellReservedForOperatorUse, PLMN_IdentityList, Q_RxLevMin,
        SI_Periodicity_r12, SIB_MappingInfo, SchedulingInfo, SchedulingInfoList,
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
    /// DCCH message does: see the ponytail note on `classify`.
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
}
