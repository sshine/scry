//! Core implementation for `scry`.

pub fn placeholder() {}

pub mod auth;
pub mod compression;
pub mod config;
pub mod copy;
pub mod digest;
pub mod encryption;
pub mod error;
pub mod manifest;
pub mod policy;
pub mod reference;
pub mod registry;
pub mod remote;
pub mod schema1;
pub mod signing;
pub mod sync;
pub mod transport;

pub use digest::{Algorithm, Digest};
pub use error::{Error, Result};
pub use manifest::{
    Descriptor, ImageConfig, ImageIndex, ImageManifest, LayerData, Platform, RawManifest,
};
pub use reference::{DockerReference, ImageReference, ReferenceSpec, Transport};
