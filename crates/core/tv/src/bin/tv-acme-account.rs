//! Make the account that Sloga TV orders certificates with. Needed once per
//! authority, before `acme_credentials` is set.
//!
//! Usage: tv-acme-account --directory <url> --agree-to-terms --out <file>
//!
//! Ordinary builds leave this program out. To build and run it, in the root of
//! the repository (this is for Let's Encrypt):
//!
//! ```text
//! cargo run --locked -p revolt-tv --features account-tool --bin tv-acme-account -- \
//!   --directory https://acme-v02.api.letsencrypt.org/directory \
//!   --out "$HOME/tv-acme-account.json"
//! ```
//!
//! 1. Run it like that first, without `--agree-to-terms`. It prints where the
//!    terms of the authority are and makes nothing.
//! 2. Read them. With `--agree-to-terms` at the end you accept them for the
//!    operator of this instance, and the account is made.
//! 3. The program prints the address of the account. It goes into the CAA record
//!    of the domain, as `accounturi`, so that no other account gets certificates.
//! 4. The file is one line of JSON. Put it between single quotes in
//!    `[features.tv]` of Revolt.overrides.toml: `acme_credentials = '...'`.
//!    `acme_directory` has to be exactly the address given as `--directory`.
//!
//! The file holds the private key of the account. Whoever has it can order in
//! the name of the account, so keep it out of the repository, chats and shared
//! folders, and keep one copy in a safe place. The program never prints the key.
//!
//! `--out` has to be a new file on a Linux disk; an existing one is never
//! overwritten. If you stop the program half way, an empty file can stay behind:
//! delete it and start again.

use std::{ffi::OsString, path::PathBuf, process::ExitCode};

use revolt_tv::acme_account::{make_account, AccountRequest};

const USAGE: &str = "usage: tv-acme-account --directory <url> [--agree-to-terms] --out <file>";

fn main() -> ExitCode {
    let Some(request) = read(std::env::args_os().skip(1)) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    match runtime.block_on(make_account(&request)) {
        Ok(address) => {
            println!("Account: {address}");
            println!("Saved in: {}", request.out.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// `None` unless everything needed is there once, and nothing else
fn read(mut args: impl Iterator<Item = OsString>) -> Option<AccountRequest> {
    let (mut directory, mut out, mut agree_to_terms) = (None, None, false);
    while let Some(arg) = args.next() {
        match arg.to_str()? {
            "--directory" if directory.is_none() => {
                directory = Some(args.next()?.into_string().ok()?);
            }
            "--out" if out.is_none() => out = Some(PathBuf::from(args.next()?)),
            "--agree-to-terms" => agree_to_terms = true,
            _ => return None,
        }
    }

    Some(AccountRequest {
        directory: directory?,
        agree_to_terms,
        out: out?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fails if: the terms count as accepted without the flag, or arguments that
    /// are not understood are passed over.
    #[test]
    fn arguments_are_read_strictly() {
        let read = |line: &str| read(line.split_whitespace().map(OsString::from));
        let request = |agree_to_terms| {
            Some(AccountRequest {
                directory: "https://acme.example/directory".to_string(),
                agree_to_terms,
                out: PathBuf::from("account.json"),
            })
        };
        let both = "--directory https://acme.example/directory --out account.json";
        assert_eq!(read(both), request(false));
        assert_eq!(read(&format!("--agree-to-terms {both}")), request(true));
        assert_eq!(read(&format!("{both} --agree-to-terms")), request(true));

        for wrong in [
            "",
            "--agree-to-terms",
            "--directory https://acme.example/directory",
            "--out account.json",
            "--directory https://acme.example/directory --out",
            &format!("{both} --agree"),
            &format!("{both} --agree-to-terms=no"),
            &format!("{both} --out other.json"),
            &format!("{both} more"),
        ] {
            assert_eq!(read(wrong), None, "{wrong}");
        }
    }
}
