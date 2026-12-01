// SPDX-License-Identifier: Apache-2.0
//! Transport traits, the method port, format policy and, with the `legacy` feature, the legacy
//! codec registries and the file transport.

#[cfg(feature = "legacy")]
pub mod codecs;
pub mod epicbox_link;
pub mod error;
pub mod features;
#[cfg(feature = "legacy")]
pub mod file;
pub mod host_rule;
#[cfg(any(test, feature = "loopback"))]
pub mod loopback;
pub mod method;
pub mod note;
pub mod policy;
pub mod transport;
