//! The agent's own identities: throwaway or person-provided mailboxes, the
//! logins it creates with them, and authenticator secrets. Secrets live in
//! the encrypted vault and are typed into pages by code; the model sees
//! addresses, sites and outcomes, never passwords, codes or link tokens.

pub mod mail;
pub mod otp;
pub mod plugin;
pub mod totp;
pub mod vault;

use serde_json::{json, Value};

use vault::{Identity, Mailbox, Vault};

/// New throwaway inboxes allowed per day, so a looping agent cannot pile up
/// accounts on the free service.
pub const MAX_NEW_PER_DAY: usize = 10;

/// What the model may know about an identity: no secrets.
pub fn summary(i: &Identity) -> Value {
    json!({
        "identity": i.id,
        "label": i.label,
        "email": i.email,
        "kind": i.mailbox.kind(),
        "loginsFor": i.logins.keys().collect::<Vec<_>>(),
        "authenticatorFor": i.totp.keys().collect::<Vec<_>>(),
    })
}

/// Make a throwaway identity with a fresh inbox and save it.
pub async fn new_throwaway(label: &str) -> Result<Identity, String> {
    {
        let v = Vault::open()?;
        let day_ago = vault::now().saturating_sub(86_400);
        let recent = v.data.identities.iter().filter(|i| matches!(i.mailbox, Mailbox::Mailtm { .. }) && i.created >= day_ago).count();
        if recent >= MAX_NEW_PER_DAY {
            return Err(format!("{MAX_NEW_PER_DAY} throwaway inboxes were made in the last day; reuse one (identity list) or remove old ones"));
        }
    }
    let base = std::env::var("TIDEGATE_MAILTM_BASE").unwrap_or_else(|_| mail::MAILTM_BASE.to_string());
    let (email, mailbox) = mail::create_throwaway(&base).await?;
    let mut v = Vault::open()?;
    let id = v.new_id();
    let label = if label.trim().is_empty() { "throwaway".to_string() } else { label.trim().chars().take(60).collect() };
    let ident = Identity {
        id,
        label,
        email,
        created: vault::now(),
        mailbox,
        logins: Default::default(),
        totp: Default::default(),
        used: Vec::new(),
    };
    v.data.identities.push(ident.clone());
    v.save()?;
    Ok(ident)
}
