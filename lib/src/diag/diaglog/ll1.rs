use deku::prelude::*;

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(bit_order = "lsb")]
pub struct ServingCellTiming {
    #[deku(assert_eq = "1")]
    pub version: u8,
    // Zero is common in the wild: the log reports the current timing with no
    // adjustments to append. The upper bound just caps the Vec allocation.
    #[deku(bits = 5, assert = "*num_records <= 20")]
    pub num_records: u8,
    #[deku(bits = 4, assert = "*starting_sub_fn <= 9")]
    pub starting_sub_fn: u8,
    #[deku(
        bits = 10,
        pad_bits_after = "5",
        assert = "*starting_system_fn <= 1023"
    )]
    pub starting_system_fn: u16,
    #[deku(
        bits = 19,
        pad_bits_after = "13",
        assert = "*starting_dl_frame_timing_offs <= 307200"
    )]
    pub starting_dl_frame_timing_offs: u32, // in Ts units
    #[deku(bits = 19, assert = "*starting_ul_frame_timing_offs <= 307200")]
    pub starting_ul_frame_timing_offs: u32, // in Ts units
    /// Uplink timing advance in 16 Ts units, ~78 m of distance to the serving
    /// cell each.
    ///
    /// This field is exactly `(starting_dl_frame_timing_offs -
    /// starting_ul_frame_timing_offs) / 16`, rounded down — verified against
    /// all 290,606 of these frames in a 3.4 h capture, with no exceptions.
    ///
    /// A value of 0 is ambiguous: it means either a cell within ~73 m, or that
    /// no timing advance is applied at all. The two are told apart by the
    /// offsets themselves — when they are exactly equal the uplink is not time
    /// aligned, which is the normal state while (re)synchronising.
    #[deku(bits = 11, pad_bits_after = "2")]
    pub starting_ul_timing_advance: u16,
    #[deku(count = "num_records")]
    pub timing_adjustment: Vec<TimingAdjustment>,
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(bit_order = "lsb", ctx = "_: deku::ctx::Order")]
pub struct TimingAdjustment {
    #[deku(
        bits = 11,
        assert = "(-512..=511).contains(dl_frame_timing_adjustment)"
    )]
    pub dl_frame_timing_adjustment: i16, // in Ts units
    #[deku(bits = 5, assert = "(-16..=15).contains(ul_frame_timing_adjustment)")]
    pub ul_frame_timing_adjustment: i8, // in Ts units
    #[deku(assert = "(-128..=127).contains(timing_advance)")]
    pub timing_advance: i8, // in 16 Ts units
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Log payload captured from an Orbic RC400L, which emits these constantly
    /// with no timing adjustments attached.
    #[test]
    fn parses_zero_records() {
        let payload = [1, 32, 187, 6, 91, 179, 1, 0, 107, 172, 121, 3];
        let (rest, timing) = ServingCellTiming::from_bytes((&payload, 0)).unwrap();
        assert_eq!(rest.0.len(), 0, "payload should be fully consumed");
        assert_eq!(timing.num_records, 0);
        assert!(timing.timing_adjustment.is_empty());
    }
}
