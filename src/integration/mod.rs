//! Shared integration boundary. No request body creates caller authority.
//!
//! Request types alone do not enable dispatch, migration or controller recovery.
pub mod request;
pub(crate) mod storage;
