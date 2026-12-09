//! Consensus: finality state machine and witness availability.
//!
//! - [`finality`]: Five-state finality state machine (Algorithm 2)
//! - [`timeout`]: Witness availability (Definition 6)

pub mod finality;
pub mod timeout;

pub use finality::FinalityStateMachine;
pub use timeout::WitnessAvailability;
