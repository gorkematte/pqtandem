//! A dated, offline inventory of public-key post-quantum schemes.
//!
//! Families are bibliographic records. A provider's ability to execute a profile
//! is measured separately. Parameter-set names refer to the cited specification.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The two primitive types in the final FIPS parameter-set inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    Kem,
    Signature,
}

/// A named parameter set, in the spelling of the referenced specification.
#[derive(Clone, Debug, Serialize)]
pub struct Profile {
    pub name: String,
    pub kind: ProfileKind,
    pub family: &'static str,
    /// Stable key in [`Catalog::sources`].
    pub standard: &'static str,
    pub security_category: u8,
}

/// A submission, specification or family. Related submission names remain
/// separate when a standard has changed since the submission.
#[derive(Debug, Deserialize, Serialize)]
pub struct Family {
    pub name: String,
    pub primitive: Primitive,
    /// Identifies the listing where the family entered this inventory.
    pub origin: String,
    pub status: FamilyStatus,
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Primitive {
    Kem,
    Signature,
    StatefulSignature,
    /// The combined category used by NIST's first-round inventory.
    PkeOrKeyEstablishment,
}

/// Describes the cited publication or selection process at the snapshot date.
/// A standard's publication status is independent of provider availability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FamilyStatus {
    FinalFips,
    IsoStandard,
    NistRecommendation,
    SelectedForStandardization,
    AdditionalRound3,
    KpqcSelected,
    StandardPredecessor,
    HistoricalSubmission,
    Merged,
    Withdrawn,
}

#[derive(Debug, Serialize)]
pub struct Catalog {
    pub schema_version: u32,
    pub as_of: &'static str,
    pub scope: &'static str,
    pub sources: BTreeMap<&'static str, &'static str>,
    pub families: Vec<Family>,
    pub fips_profiles: Vec<Profile>,
    /// Profiles from the initial public draft of SP 800-230.
    pub draft_profiles: Vec<Profile>,
}

impl Profile {
    fn new(
        name: String,
        family: &'static str,
        kind: ProfileKind,
        standard: &'static str,
        security_category: u8,
    ) -> Self {
        Self {
            name,
            family,
            kind,
            standard,
            security_category,
        }
    }
}

/// Every parameter set in the final FIPS 203, FIPS 204 and FIPS 205 standards.
/// A signature profile here refers to the pure operation. Prehash interfaces and
/// protocol-specific combinations are separate choices.
pub fn fips_profiles() -> Vec<Profile> {
    let mut profiles = Vec::with_capacity(18);
    for (level, category) in [(512, 1), (768, 3), (1024, 5)] {
        profiles.push(Profile::new(
            format!("ML-KEM-{level}"),
            "ML-KEM",
            ProfileKind::Kem,
            "fips203",
            category,
        ));
    }
    for (level, category) in [(44, 2), (65, 3), (87, 5)] {
        profiles.push(Profile::new(
            format!("ML-DSA-{level}"),
            "ML-DSA",
            ProfileKind::Signature,
            "fips204",
            category,
        ));
    }
    for hash in ["SHA2", "SHAKE"] {
        for (bits, category) in [(128, 1), (192, 3), (256, 5)] {
            for variant in ["s", "f"] {
                profiles.push(Profile::new(
                    format!("SLH-DSA-{hash}-{bits}{variant}"),
                    "SLH-DSA",
                    ProfileKind::Signature,
                    "fips205",
                    category,
                ));
            }
        }
    }
    profiles
}

fn draft_profiles() -> Vec<Profile> {
    let mut profiles = Vec::with_capacity(6);
    for hash in ["SHA2", "SHAKE"] {
        for (bits, category) in [(128, 1), (192, 3), (256, 5)] {
            profiles.push(Profile::new(
                format!("SLH-DSA-{hash}-{bits}-24"),
                "SLH-DSA",
                ProfileKind::Signature,
                "sp800230ipd",
                category,
            ));
        }
    }
    profiles
}

/// Return the release's self-contained catalog and its source index.
pub fn catalog() -> Catalog {
    Catalog {
        schema_version: 1,
        as_of: "2026-12-12",
        scope: "All 69 initial NIST PQC submissions, all 40 initial NIST additional signature submissions, and the named mergers, standards and KpqC selections listed here. Counts are submission or family records and may include predecessors. Explicit parameter-set coverage is the 18 final FIPS 203/204/205 sets plus the six SP 800-230 draft sets. Other families are listed at family level. Historical records describe the cited process. Presence is neither a deployment recommendation nor evidence of an implementation.",
        sources: serde_json::from_str(include_str!("catalog/sources.json"))
            .expect("validated catalog sources"),
        families: serde_json::from_str(include_str!("catalog/families.json"))
            .expect("validated catalog families"),
        fips_profiles: fips_profiles(),
        draft_profiles: draft_profiles(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn snapshot_covers_the_published_rosters_and_resolves_its_sources() {
        let c = catalog();
        let mut names = HashSet::new();
        for entry in &c.families {
            assert!(
                names.insert(entry.name.to_lowercase()),
                "duplicate {}",
                entry.name
            );
            assert!(!entry.sources.is_empty());
            assert!(
                entry
                    .sources
                    .iter()
                    .all(|id| c.sources.contains_key(id.as_str())),
                "{}",
                entry.name
            );
        }
        let original: Vec<_> = c
            .families
            .iter()
            .filter(|f| f.origin == "nist_original_round1")
            .collect();
        assert_eq!(original.len(), 69);
        assert_eq!(
            original
                .iter()
                .filter(|f| f.primitive == Primitive::Signature)
                .count(),
            20
        );
        assert_eq!(
            c.families
                .iter()
                .filter(|f| f.origin == "nist_additional_round1")
                .count(),
            40
        );
        assert_eq!(
            c.families
                .iter()
                .filter(|f| f.status == FamilyStatus::AdditionalRound3)
                .count(),
            8
        );
        assert_eq!(
            c.families.iter().find(|f| f.name == "HAWK").unwrap().status,
            FamilyStatus::Withdrawn
        );
        assert_eq!(
            c.families
                .iter()
                .filter(|f| f.status == FamilyStatus::KpqcSelected)
                .count(),
            4
        );
    }

    #[test]
    fn final_profiles_use_distinct_names_and_exclude_drafts() {
        let c = catalog();
        assert_eq!(c.fips_profiles.len(), 18);
        assert_eq!(c.draft_profiles.len(), 6);
        let mut names = HashSet::new();
        for profile in c.fips_profiles.iter().chain(&c.draft_profiles) {
            assert!(names.insert(&profile.name));
            assert!(c.sources.contains_key(profile.standard));
            assert!(c.families.iter().any(|f| f.name == profile.family));
        }
        assert_eq!(
            c.fips_profiles
                .iter()
                .filter(|p| p.kind == ProfileKind::Kem)
                .count(),
            3
        );
        assert!(c.fips_profiles.iter().all(|p| !p.name.ends_with("-24")));
        assert!(c.draft_profiles.iter().all(|p| p.name.ends_with("-24")));
    }
}
