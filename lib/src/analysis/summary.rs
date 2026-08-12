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
    DL_DCCH_MessageType, DL_DCCH_MessageType_c1,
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
    }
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
    use telcom_parser::lte_rrc::UL_DCCH_Message;

    fn ctx(uplink: Option<bool>) -> ObservationContext {
        ObservationContext {
            timestamp: "2026-08-12T12:58:17.804Z".parse().unwrap(),
            earfcn: Some(2001),
            uplink,
        }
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
}
