//! The logon: the host facility, as a trait.
//!
//! On Windows a username and password are proven by handing them to the
//! Local Security Authority, by `LogonUserW`. [`Unreachable`] is what
//! stands there on every other operating system: it refuses every logon and
//! says why. [`InProcess`] is a security authority that lives in the
//! process, which is what the tests run against.

use std::fmt;

use crate::account::Account;
use identity::authenticate::AuthenticateError;
use identity::authenticate::store::CredentialStore;

/// Why [`Unreachable`] refuses, word for word.
pub const UNREACHABLE: &str = "no Windows logon is reachable on this host";

/// What the host concluded, by the Win32 errors a logon meets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The logon held.
    Success,
    /// `ERROR_LOGON_FAILURE`: unknown user name or bad password; Windows
    /// does not say which.
    LogonFailure,
    /// `ERROR_ACCOUNT_RESTRICTION`: the account may not log on so — an empty
    /// password, or a policy.
    AccountRestriction,
    /// `ERROR_INVALID_LOGON_HOURS`: the account may not log on at this hour.
    InvalidLogonHours,
    /// `ERROR_INVALID_WORKSTATION`: the account may not log on to this host.
    InvalidWorkstation,
    /// `ERROR_PASSWORD_EXPIRED`: the password is right and must be changed.
    PasswordExpired,
    /// `ERROR_ACCOUNT_DISABLED`: the password is right and the account is
    /// disabled.
    AccountDisabled,
    /// `ERROR_LOGON_TYPE_NOT_GRANTED`: the account may not be reached over
    /// the network.
    LogonTypeNotGranted,
    /// `ERROR_ACCOUNT_EXPIRED`: the password is right and the account is
    /// over.
    AccountExpired,
    /// `ERROR_PASSWORD_MUST_CHANGE`: the password is right and must be
    /// changed before the first logon.
    PasswordMustChange,
    /// `ERROR_ACCOUNT_LOCKED_OUT`: the account takes no logon for now.
    AccountLockedOut,
}

impl Outcome {
    /// Every outcome that is a verdict on the credential and refuses it.
    const REFUSALS: [Self; 10] = [
        Self::LogonFailure,
        Self::AccountRestriction,
        Self::InvalidLogonHours,
        Self::InvalidWorkstation,
        Self::PasswordExpired,
        Self::AccountDisabled,
        Self::LogonTypeNotGranted,
        Self::AccountExpired,
        Self::PasswordMustChange,
        Self::AccountLockedOut,
    ];

    /// The refusal the Win32 error `code` is; `None` where it is no verdict
    /// on the credential, a domain that did not answer say.
    #[must_use]
    pub fn of(code: u32) -> Option<Self> {
        Self::REFUSALS
            .into_iter()
            .find(|refusal| refusal.code() == code)
    }

    /// The Win32 error code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Success => 0,
            Self::LogonFailure => 1326,
            Self::AccountRestriction => 1327,
            Self::InvalidLogonHours => 1328,
            Self::InvalidWorkstation => 1329,
            Self::PasswordExpired => 1330,
            Self::AccountDisabled => 1331,
            Self::LogonTypeNotGranted => 1385,
            Self::AccountExpired => 1793,
            Self::PasswordMustChange => 1907,
            Self::AccountLockedOut => 1909,
        }
    }

    /// The Win32 name for it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Success => "ERROR_SUCCESS",
            Self::LogonFailure => "ERROR_LOGON_FAILURE",
            Self::AccountRestriction => "ERROR_ACCOUNT_RESTRICTION",
            Self::InvalidLogonHours => "ERROR_INVALID_LOGON_HOURS",
            Self::InvalidWorkstation => "ERROR_INVALID_WORKSTATION",
            Self::LogonTypeNotGranted => "ERROR_LOGON_TYPE_NOT_GRANTED",
            Self::AccountExpired => "ERROR_ACCOUNT_EXPIRED",
            Self::PasswordMustChange => "ERROR_PASSWORD_MUST_CHANGE",
            Self::PasswordExpired => "ERROR_PASSWORD_EXPIRED",
            Self::AccountDisabled => "ERROR_ACCOUNT_DISABLED",
            Self::AccountLockedOut => "ERROR_ACCOUNT_LOCKED_OUT",
        }
    }
}

/// The host's logon facility.
pub trait Logon: Send + Sync {
    /// Log `account` on with `password`, over the network and without a
    /// desktop, and answer with what the host concluded.
    ///
    /// # Errors
    ///
    /// The facility could not be asked at all, which is not a verdict on
    /// the credential.
    fn logon(&self, account: &Account, password: &str) -> Result<Outcome, AuthenticateError>;
}

/// The facility of a host that is not Windows: every logon is refused with
/// the reason.
#[derive(Clone, Copy, Debug, Default)]
pub struct Unreachable;

impl Logon for Unreachable {
    fn logon(&self, account: &Account, _password: &str) -> Result<Outcome, AuthenticateError> {
        Err(AuthenticateError::new(format!(
            "{UNREACHABLE}: it is not Windows, so '{account}' was not logged on"
        )))
    }
}

/// A security authority in the process: accounts enrolled by domain and
/// user, compared without regard to case as Windows compares them, with the
/// passwords kept as the capability's salted verifiers.
pub struct InProcess {
    store: CredentialStore,
    disabled: Vec<String>,
    locked_out: Vec<String>,
}

/// The accounts disabled and locked out: a verifier is never printed.
impl fmt::Debug for InProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InProcess")
            .field("disabled", &self.disabled)
            .field("locked_out", &self.locked_out)
            .finish_non_exhaustive()
    }
}

impl InProcess {
    /// An authority with no accounts, deriving verifiers with `iterations`.
    #[must_use]
    pub fn new(iterations: u32) -> Self {
        Self {
            store: CredentialStore::with_iterations(iterations),
            disabled: Vec::new(),
            locked_out: Vec::new(),
        }
    }

    /// Enroll `account` with `password`.
    #[must_use]
    pub fn with_account(mut self, account: &Account, password: &str) -> Self {
        self.store.insert(&account.canonical(), password);
        self
    }

    /// Disable `account`: its password still checks, and it may not log on.
    #[must_use]
    pub fn with_disabled(mut self, account: &Account) -> Self {
        self.disabled.push(account.canonical());
        self
    }

    /// Lock `account` out: no logon is taken, right password or wrong.
    #[must_use]
    pub fn with_locked_out(mut self, account: &Account) -> Self {
        self.locked_out.push(account.canonical());
        self
    }
}

impl Logon for InProcess {
    fn logon(&self, account: &Account, password: &str) -> Result<Outcome, AuthenticateError> {
        let name = account.canonical();
        if self.locked_out.contains(&name) {
            return Ok(Outcome::AccountLockedOut);
        }
        if !self.store.verify(&name, password) {
            return Ok(Outcome::LogonFailure);
        }
        if self.disabled.contains(&name) {
            return Ok(Outcome::AccountDisabled);
        }
        Ok(Outcome::Success)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(name: &str) -> Account {
        Account::parse(name, None).expect("the account name should read")
    }

    fn authority() -> InProcess {
        InProcess::new(64)
            .with_account(&account("CORP\\alice"), "pencil")
            .with_account(&account("CORP\\retired"), "pencil")
            .with_account(&account("CORP\\hammered"), "pencil")
            .with_disabled(&account("CORP\\retired"))
            .with_locked_out(&account("CORP\\hammered"))
    }

    #[test]
    fn the_in_process_authority_concludes_as_windows_does() {
        let authority = authority();
        let logon = |name: &str, password: &str| {
            authority
                .logon(&account(name), password)
                .expect("the authority should be asked")
        };
        assert_eq!(logon("CORP\\alice", "pencil"), Outcome::Success);
        assert_eq!(logon("corp\\ALICE", "pencil"), Outcome::Success);
        assert_eq!(logon("alice@CORP", "pencil"), Outcome::Success);
        assert_eq!(logon("CORP\\alice", "Pencil"), Outcome::LogonFailure);
        assert_eq!(logon("OTHER\\alice", "pencil"), Outcome::LogonFailure);
        assert_eq!(logon("alice", "pencil"), Outcome::LogonFailure);
        assert_eq!(logon("CORP\\retired", "pencil"), Outcome::AccountDisabled);
        assert_eq!(logon("CORP\\retired", "pen"), Outcome::LogonFailure);
        assert_eq!(logon("CORP\\hammered", "pencil"), Outcome::AccountLockedOut);
    }

    #[test]
    fn an_outcome_carries_its_win32_code_and_name() {
        assert_eq!(Outcome::Success.code(), 0);
        assert_eq!(Outcome::LogonFailure.code(), 1326);
        assert_eq!(Outcome::PasswordExpired.name(), "ERROR_PASSWORD_EXPIRED");
        assert_eq!(Outcome::AccountDisabled.code(), 1331);
        assert_eq!(Outcome::AccountLockedOut.code(), 1909);
        assert_eq!(Outcome::of(1907), Some(Outcome::PasswordMustChange));
        // The domain has no logon server to ask: no verdict on anyone.
        assert_eq!(Outcome::of(1311), None);
        assert_eq!(Outcome::of(0), None);
    }

    #[test]
    fn the_unreachable_facility_logs_nobody_on_and_says_why() {
        let failure = Unreachable
            .logon(&account("CORP\\alice"), "pencil")
            .expect_err("the unreachable facility should refuse every logon");
        assert!(
            failure.message.starts_with(UNREACHABLE),
            "{}",
            failure.message
        );
        assert!(
            failure.message.contains("'corp\\alice'"),
            "{}",
            failure.message
        );
        assert!(!failure.message.contains("pencil"));
    }
}
