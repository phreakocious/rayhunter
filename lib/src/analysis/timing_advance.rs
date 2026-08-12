//! Detects the serving cell's distance collapsing to near zero.
//!
//! Timing advance is the correction the network tells the handset to apply so
//! its uplink arrives aligned at the tower, so it is a coarse ranging measure:
//! one unit is ~78 m. A macro cell is hundreds of metres to several km away. A
//! portable IMSI catcher is in a car or a backpack, metres away, so it reads
//! near zero.
//!
//! The signal is not "TA is small" — plenty of legitimate cells are close — but
//! a *collapse*: a multi-km serving cell replaced, between one report and the
//! next, by something close enough to be in the room. Timing advance tracks
//! movement smoothly (adjacent reports differ by one unit at a time), so a
//! single step from kilometres to metres is not something walking or driving
//! produces.
//!
//! The field is trustworthy: across all 290,606 of these frames in a 3.4 h
//! capture, `starting_ul_timing_advance` was exactly the downlink/uplink frame
//! timing difference divided by 16, without exception. The trap is that a
//! *zero* does not mean zero distance — see `ul_sync_established`.

use std::borrow::Cow;

use super::analyzer::{Analyzer, Event, EventType};
use super::information_element::{InformationElement, METRES_PER_TA_UNIT};
use super::summary::PHY_TIMING;

/// At or below this, the "cell" is within ~160 m.
const NEAR_TA: u16 = 2;

/// Above this, the cell is at least ~1 km off. Between the two is the ambiguous
/// middle where ordinary small cells live, and nothing fires.
const FAR_TA: u16 = 13;

/// Consecutive distant readings needed before a second warning can fire.
///
/// Reports arrive at ~24/second, so this is about a second of being back on a
/// distant cell. Real collapses observed so far flap — `39 0 39 0 39 0 39` —
/// and every one of those single distant readings would otherwise re-arm the
/// warning and report one episode several times.
const RE_ARM_READINGS: u32 = 24;

pub struct TimingAdvanceAnalyzer {
    previous: Option<u16>,
    /// Suppresses repeat warnings for one episode. A flapping cell would
    /// otherwise emit at the report rate.
    in_episode: bool,
    far_streak: u32,
}

impl TimingAdvanceAnalyzer {
    pub fn new() -> Self {
        TimingAdvanceAnalyzer {
            previous: None,
            in_episode: false,
            far_streak: 0,
        }
    }
}

impl Default for TimingAdvanceAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl Analyzer for TimingAdvanceAnalyzer {
    fn get_name(&self) -> Cow<'_, str> {
        Cow::from("Timing Advance Collapse")
    }

    fn get_description(&self) -> Cow<'_, str> {
        Cow::from(
            "Tests whether the distance to the serving cell, measured by uplink timing advance, \
             drops from kilometres to near zero in a single step. A portable IMSI catcher is \
             metres away, where a macro cell is not. Handing over to a legitimate nearby small \
             cell — a femtocell in an office, a venue's indoor cell, a temporary cell at an event \
             — looks the same from timing advance alone, so treat this as a prompt to check what \
             cell you are on, not as a detection on its own.",
        )
    }

    fn get_version(&self) -> u32 {
        1
    }

    fn inputs(&self) -> &'static [&'static str] {
        &[PHY_TIMING]
    }

    fn analyze_information_element(
        &mut self,
        ie: &InformationElement,
        _packet_num: usize,
    ) -> Option<Event> {
        let InformationElement::LtePhyTiming(timing) = ie else {
            return None;
        };
        // An unaligned uplink reports a timing advance of zero without the cell
        // being anywhere near. Every zero seen in testing so far was this —
        // three frames during an attach that the network then rejected — so
        // reading them as distance is how this heuristic cries wolf. They are
        // not a baseline observation either.
        if !timing.ul_sync_established {
            return None;
        }
        let current = timing.timing_advance;
        let previous = self.previous.replace(current);

        if current > NEAR_TA {
            if current >= FAR_TA {
                self.far_streak += 1;
                if self.far_streak >= RE_ARM_READINGS {
                    self.in_episode = false;
                }
            } else {
                self.far_streak = 0;
            }
            return None;
        }
        self.far_streak = 0;
        if self.in_episode {
            return None;
        }
        // ponytail: distance alone, no cell identity. Correlating with the
        // serving cell ID from SIB1 would separate a handover to a real small
        // cell from a cell that appeared underneath us; that needs the cell
        // identity plumbed into this analyzer's state, so it waits for evidence
        // that this fires often enough to be worth the extra state.
        let previous = previous?;
        if previous < FAR_TA {
            return None;
        }
        self.in_episode = true;
        Some(Event {
            event_type: EventType::Low,
            message: format!(
                "Serving cell distance collapsed from ~{:.0} m to ~{:.0} m (timing advance \
                 {previous} -> {current}) in one step. Check which cell you are camped on.",
                previous as f64 * METRES_PER_TA_UNIT,
                current as f64 * METRES_PER_TA_UNIT,
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::information_element::LtePhyTiming;

    fn ie(timing_advance: u16) -> InformationElement {
        InformationElement::LtePhyTiming(LtePhyTiming {
            timing_advance,
            ul_sync_established: true,
        })
    }

    fn unsynced() -> InformationElement {
        InformationElement::LtePhyTiming(LtePhyTiming {
            timing_advance: 0,
            ul_sync_established: false,
        })
    }

    fn feed(analyzer: &mut TimingAdvanceAnalyzer, values: &[u16]) -> usize {
        values
            .iter()
            .filter(|&&v| analyzer.analyze_information_element(&ie(v), 0).is_some())
            .count()
    }

    #[test]
    fn collapse_from_far_fires_once() {
        let mut a = TimingAdvanceAnalyzer::new();
        // Values from a real capture: a cell at ~3 km, then something in the room.
        assert_eq!(feed(&mut a, &[39, 39, 38, 39, 0]), 1);
        // Still near: no repeat, even though reports arrive ~24/second.
        assert_eq!(feed(&mut a, &[0, 1, 0, 2, 0]), 0);
    }

    /// Verbatim from a real capture: camped ~3 km out, three zero readings
    /// inside 41 ms, then a different cell ~8.7 km out. Those zeros were the
    /// uplink not being time aligned during an attach the network went on to
    /// reject — the only zeros in 290,606 frames — so nothing should fire.
    #[test]
    fn an_unaligned_uplink_during_attach_is_not_a_collapse() {
        let mut a = TimingAdvanceAnalyzer::new();
        let mut fired = 0;
        for step in [39, 39, 39, 39, 39, 39, -1, 39, -1, 39, -1, 39] {
            let element = if step < 0 {
                unsynced()
            } else {
                ie(step as u16)
            };
            fired += a.analyze_information_element(&element, 0).is_some() as usize;
        }
        assert_eq!(fired, 0, "an unaligned uplink is not a cell in the room");
    }

    /// The same shape, but with the uplink genuinely aligned at a tiny advance,
    /// is a real collapse and fires once.
    #[test]
    fn a_flapping_collapse_is_one_episode() {
        let mut a = TimingAdvanceAnalyzer::new();
        let mut seq = vec![39, 39, 39, 39, 39, 39, 0, 39, 0, 39, 0, 39];
        seq.extend(std::iter::repeat_n(111, 34));
        assert_eq!(feed(&mut a, &seq), 1);
    }

    #[test]
    fn re_arms_after_returning_to_a_distant_cell() {
        let mut a = TimingAdvanceAnalyzer::new();
        assert_eq!(feed(&mut a, &[39, 0]), 1);
        // A single distant reading is not enough to re-arm...
        assert_eq!(feed(&mut a, &[39, 0]), 0);
        // ...but sustained distance is.
        let sustained: Vec<u16> = std::iter::repeat_n(39, RE_ARM_READINGS as usize).collect();
        assert_eq!(feed(&mut a, &sustained), 0);
        assert_eq!(feed(&mut a, &[0]), 1);
    }

    #[test]
    fn ordinary_movement_and_nearby_cells_stay_quiet() {
        let mut a = TimingAdvanceAnalyzer::new();
        // Driving toward a tower steps one unit at a time, never far -> near.
        let approach: Vec<u16> = (0..40).rev().collect();
        assert_eq!(feed(&mut a, &approach), 0);
        // Camping on a genuinely close cell the whole time.
        assert_eq!(feed(&mut TimingAdvanceAnalyzer::new(), &[1, 0, 1, 2, 0]), 0);
        // A drop that stops in the ambiguous middle is not a collapse.
        assert_eq!(feed(&mut TimingAdvanceAnalyzer::new(), &[111, 8]), 0);
        // A first-ever reading of zero has no baseline to collapse from.
        assert_eq!(feed(&mut TimingAdvanceAnalyzer::new(), &[0]), 0);
    }

    #[test]
    fn ignores_unrelated_information_elements() {
        let mut a = TimingAdvanceAnalyzer::new();
        assert!(
            a.analyze_information_element(&InformationElement::GSM, 0)
                .is_none()
        );
        // and does not treat that as a baseline observation
        assert_eq!(feed(&mut a, &[0]), 0);
    }
}
