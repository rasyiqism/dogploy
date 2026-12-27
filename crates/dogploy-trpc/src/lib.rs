//! tRPC v11 protocol codec, superjson support, and procedure dispatcher.

pub mod error;
pub mod protocol;
pub mod router;
pub mod superjson;

pub use error::{TrpcError, TrpcErrorCode};
pub use protocol::ProcedureKind;
pub use router::{TrpcContext, TrpcOutput, TrpcRouter};
pub use superjson::{SuperJsonValue, SuperValue};
