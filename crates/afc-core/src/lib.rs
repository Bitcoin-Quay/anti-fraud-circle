pub mod claim;
pub mod distress;
pub mod evidence;
pub mod identity;
pub mod manifest;
pub mod network;
pub mod params;
pub mod registry;
pub mod secret_file;
pub mod signing;
pub mod trigger;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use claim::{ClaimBreakdown, compute_claim};
pub use distress::DistressEnvelope;
pub use evidence::{EvidenceEvent, EvidenceLog};
pub use identity::{IdentityError, MemberIdentity};
pub use manifest::AuthorizedSpendManifest;
pub use network::{CircleNetwork, NetworkError};
pub use params::{CircleParams, load_params_toml};
pub use registry::{OutpointRef, RegistrationRecord, RegistrySnapshot, destination_change_allowed};
pub use secret_file::create_secret_file;
pub use signing::{PROTOCOL_VERSION, SigningError, tagged_hash};
pub use trigger::{
    TriggerInput, TriggerVerdict, check_recovery, decode_recovery, evaluate_trigger,
    normal_fee_estimate, recovery_fee,
};
