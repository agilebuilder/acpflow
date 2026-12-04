//! Shared integration boundary. No request body creates caller authority.
//!
//! Request types alone do not enable dispatch, migration or controller recovery.
pub(crate) mod admission;
pub mod facade;
pub(crate) mod guard;
pub mod request;
pub(crate) mod storage;
