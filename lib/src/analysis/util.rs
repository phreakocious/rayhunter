//! Shared helpers for analyzers and the capture summary.

use telcom_parser::lte_rrc::{MCC_MNC_Digit, PLMN_IdentityList};

/// Formats a SIB1 PLMN list as `"MCC-MNC"` strings, in list order.
///
/// A `PLMN-Identity` may omit its MCC, which per 3GPP TS 36.331 means it is the
/// same as the previous entry in the list. Dropping that inheritance renders
/// FirstNet's 313-100 as "-100", so a shared cell looks like it advertises a
/// malformed PLMN rather than a second carrier.
pub fn format_plmn_list(list: &PLMN_IdentityList) -> Vec<String> {
    let mut last_mcc = String::new();
    let mut out = Vec::with_capacity(list.0.len());
    for info in &list.0 {
        if let Some(mcc) = &info.plmn_identity.mcc {
            last_mcc = digits_to_string(&mcc.0);
        }
        out.push(format!(
            "{}-{}",
            last_mcc,
            digits_to_string(&info.plmn_identity.mnc.0)
        ));
    }
    out
}

fn digits_to_string(digits: &[MCC_MNC_Digit]) -> String {
    digits
        .iter()
        .map(|MCC_MNC_Digit(n)| n.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use telcom_parser::lte_rrc::{
        MCC, MCC_MNC_Digit, MNC, PLMN_Identity, PLMN_IdentityInfo,
        PLMN_IdentityInfoCellReservedForOperatorUse, PLMN_IdentityList,
    };

    fn digits(s: &str) -> Vec<MCC_MNC_Digit> {
        s.chars()
            .map(|c| MCC_MNC_Digit(c.to_digit(10).unwrap() as u8))
            .collect()
    }

    fn info(mcc: Option<&str>, mnc: &str) -> PLMN_IdentityInfo {
        PLMN_IdentityInfo {
            plmn_identity: PLMN_Identity {
                mcc: mcc.map(|m| MCC(digits(m))),
                mnc: MNC(digits(mnc)),
            },
            cell_reserved_for_operator_use: PLMN_IdentityInfoCellReservedForOperatorUse(1),
        }
    }

    #[test]
    fn single_plmn() {
        let list = PLMN_IdentityList(vec![info(Some("310"), "260")]);
        assert_eq!(format_plmn_list(&list), vec!["310-260"]);
    }

    #[test]
    fn multiple_plmns_keep_order() {
        // The AT&T cells in the 08-11 capture: AT&T Mobility plus FirstNet.
        let list = PLMN_IdentityList(vec![info(Some("310"), "410"), info(Some("313"), "100")]);
        assert_eq!(format_plmn_list(&list), vec!["310-410", "313-100"]);
    }

    #[test]
    fn omitted_mcc_inherits_from_previous() {
        // 3GPP TS 36.331: an absent MCC means "same as the previous entry".
        let list = PLMN_IdentityList(vec![info(Some("310"), "410"), info(None, "100")]);
        assert_eq!(format_plmn_list(&list), vec!["310-410", "310-100"]);
    }

    #[test]
    fn leading_omitted_mcc_yields_empty_mcc_not_panic() {
        let list = PLMN_IdentityList(vec![info(None, "260")]);
        assert_eq!(format_plmn_list(&list), vec!["-260"]);
    }
}
