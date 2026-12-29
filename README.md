# xmip-core-authenticate-windows

Authenticate by a Windows account, inward: a user and password through the host's own logon. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

- **Inward**, `WindowsAuthenticator` reads a `username` claim's name as an account — `CORP\alice`, `alice@corp.example`, or a bare `alice` in the configured domain, one account however written (`identify::UserPrincipalName`, ADR-0054) — and hands it with its `password` proof to the host's logon facility. A logon that holds proves the claim; `ERROR_LOGON_FAILURE` refuses it without saying whether the name or the password was wrong, as Windows does not; a disabled or locked-out account or an expired password is refused with Win32's name for it.
- **Outward**, nothing: a Kerberos ticket or an NTLM logon Xmip presents is `kerberos`'s or `ntlm`'s.

The host facility is the `Logon` trait: on Windows a network logon by `LogonUserW`, called from `src/logon_user.rs`, the crate's one file of unsafe code, its token let go of at once; elsewhere every logon is refused saying why. An account needs the right to be reached over the network (`SeNetworkLogonRight`). `InProcess` is a security authority in the process, which the tests prove the path against.

The module declares its mechanism, `windows` (`mechanism()`), so a Receive Location can say which verifier it takes. `xmip-service` does not link it (open problem 33).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
