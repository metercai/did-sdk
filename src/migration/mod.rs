//! Host migration grant core types.
//!
//! did-sdk only defines the canonical grant data model and signature verification. It does not
//! implement the App/provider migration orchestration, migration worklist execution or any
//! stateful replay ledger. Callers must persist the `migration_id` binding and one-time
//! challenge decisions.

pub mod grant;
pub mod reissue;
pub mod service_reissue;

pub use grant::{
    MigrationGrantAction, MigrationGrantError, MigrationGrantSignatures, MigrationGrantSignerRole,
    MigrationNewHost, MigrationOldHost, PERSON_HOST_MIGRATION_GRANT_PROFILE,
    PERSON_HOST_MIGRATION_GRANT_SIGNING_DOMAIN, PersonHostMigrationGrant,
};
pub use reissue::{
    PersonIdentityReissueDecision, PersonIdentityReissueError, PersonIdentityReissueInput,
    PersonIdentityReissuePlan,
};
pub use service_reissue::{
    PersonServiceRelationshipReissueDecision, PersonServiceRelationshipReissueError,
    PersonServiceRelationshipReissueInput, PersonServiceRelationshipReissuePlan,
};
