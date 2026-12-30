//! The host's own logon facility: `LogonUserW`, asked for one logon at a
//! time.
//!
//! A network logon, which starts no desktop and caches nothing, and which
//! the account's right to be reached over the network decides. The Local
//! Security Authority answers it for an account of the host and for one of
//! a domain the host trusts, through the security package it chooses. The
//! token a logon gives is let go of at once: what is asked is whether the
//! password is the account's, and nothing here acts as the account.
#![expect(
    unsafe_code,
    reason = "a logon is Windows' to conclude: its call and the closing of the token it gives, \
              each with its SAFETY line"
)]

use std::ffi::c_void;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr;

use identity::authenticate::AuthenticateError;
use identity::authenticate::zeroed::Zeroizing;

use crate::account::Account;
use crate::logon::{Logon, Outcome};

/// The host's facility.
#[derive(Clone, Copy, Debug, Default)]
pub struct LogonUser;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn LogonUserW(
        user: *const u16,
        domain: *const u16,
        password: *const u16,
        kind: u32,
        provider: u32,
        token: *mut *mut c_void,
    ) -> i32;
}

/// `LOGON32_LOGON_NETWORK`.
const NETWORK: u32 = 3;
/// `LOGON32_PROVIDER_DEFAULT`.
const DEFAULT: u32 = 0;

/// `text` as Windows reads it, UTF-16 and a NUL.
fn wide(what: &str, text: &str) -> Result<Zeroizing<Vec<u16>>, AuthenticateError> {
    if text.contains('\0') {
        return Err(AuthenticateError::new(format!("the {what} holds a NUL")));
    }
    let mut wide = Vec::with_capacity(text.len() + 1);
    wide.extend(text.encode_utf16().chain([0]));
    Ok(Zeroizing::new(wide))
}

impl Logon for LogonUser {
    fn logon(&self, account: &Account, password: &str) -> Result<Outcome, AuthenticateError> {
        // `.` is the host itself (LogonUserW, lpszDomain).
        let domain = account.domain.as_deref().unwrap_or(".");
        let domain = wide("domain", domain)?;
        let user = wide("username", &account.user)?;
        let password = wide("password", password)?;
        let mut token = ptr::null_mut();
        // SAFETY: three NUL-terminated UTF-16 strings and the place for a
        // handle, each standing until the call returns.
        let held = unsafe {
            LogonUserW(
                user.as_ptr(),
                domain.as_ptr(),
                password.as_ptr(),
                NETWORK,
                DEFAULT,
                &raw mut token,
            )
        };
        if held == 0 {
            let why = std::io::Error::last_os_error();
            let code = why.raw_os_error().and_then(|code| u32::try_from(code).ok());
            return code.and_then(Outcome::of).ok_or_else(|| {
                AuthenticateError::new(format!("the host logged '{account}' on nowhere: {why}"))
            });
        }
        // SAFETY: the token just given, this program's alone to close.
        drop(unsafe { OwnedHandle::from_raw_handle(token) });
        Ok(Outcome::Success)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_the_host_does_not_have_is_refused_by_windows_itself() {
        let name = format!("xmip-nobody-{}", std::process::id());
        let account = Account::parse(&name, None).expect("a name");
        let outcome = LogonUser.logon(&account, "pencil").expect("concluded");
        assert_eq!(outcome, Outcome::LogonFailure);
    }

    #[test]
    fn a_password_windows_would_cut_short_never_reaches_it() {
        let account = Account::parse("alice", None).expect("a name");
        let refused = LogonUser.logon(&account, "pen\0cil").expect_err("a NUL");
        assert!(refused.message.contains("NUL"), "{refused}");
    }
}
