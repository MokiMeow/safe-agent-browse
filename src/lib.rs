//! tidegate: a local connection that gives an AI agent safe access to the web.
//!
//! The agent asks for a page or a browser action. tidegate picks the safest
//! route that works (a company's own agent interface first, then a plain
//! fetch, then a browser, then a stealth browser, then a hand-off to the
//! person), checks the result in code, and reports what it tried.

pub mod boundary;
pub mod botauth;
pub mod bridge;
pub mod policy;
pub mod setup;
pub mod discover;
pub mod engines;
pub mod fetch;
pub mod guard;
pub mod guard_proxy;
pub mod identity;
pub mod install;
pub mod markdown;
pub mod mcp;
pub mod outcome;
pub mod pap;
pub mod router;
