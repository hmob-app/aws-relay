//! The hmob relay: shared code for the relay and authorizer Lambda functions.

pub mod apigw;
pub mod auth;
pub mod dynamo;
pub mod protocol;
pub mod relay;
pub mod store;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod relay_race_tests;
#[cfg(test)]
mod relay_tests;
