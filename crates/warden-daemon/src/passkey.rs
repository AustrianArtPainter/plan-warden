//! A single-user localhost RP. Only the separate, short-lived enrollment server
//! can add credentials. All daemons serialize counter updates and revocation.
use crate::global;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ciborium::Value as Cbor;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::Write,
    time::{Duration, Instant},
};

pub fn random() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("system randomness: {e}"))?;
    Ok(bytes)
}
pub fn token() -> Result<String> {
    Ok(B64.encode(random()?))
}
#[derive(Serialize, Deserialize)]
pub struct Credential {
    pub credential_id: String,
    pub public_key: String,
    pub sign_count: u32,
    pub note: String,
}
fn credentials() -> Result<Vec<Credential>> {
    let file = global::directory()?.join("allowed_webauthn.json");
    match fs::symlink_metadata(&file) {
        Ok(m) => {
            ensure!(m.is_file(), "invalid credential file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                ensure!(
                    m.permissions().mode() & 0o077 == 0,
                    "credential store requires mode 0600"
                );
            }
            Ok(serde_json::from_slice(&fs::read(file)?)?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e.into()),
    }
}
fn update<T>(edit: impl FnOnce(&mut Vec<Credential>) -> Result<T>) -> Result<T> {
    let dir = global::private_directory()?;
    let lock = fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("approvers.lock"))?;
    lock.lock()?;
    let mut keys = credentials()?;
    let result = edit(&mut keys)?;
    let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
    temp.write_all(&serde_json::to_vec_pretty(&keys)?)?;
    temp.as_file().sync_all()?;
    temp.persist(dir.join("allowed_webauthn.json"))?;
    Ok(result)
}
pub fn list() -> Result<Vec<Credential>> {
    credentials()
}
pub fn revoke(id: &str) -> Result<()> {
    update(|keys| {
        let index = keys
            .iter()
            .position(|k| k.credential_id == id)
            .context("unknown credential")?;
        keys.remove(index);
        Ok(())
    })
}
fn cbor(bytes: &[u8]) -> Result<Cbor> {
    let mut reader = bytes;
    let value = ciborium::de::from_reader(&mut reader)?;
    ensure!(reader.is_empty(), "trailing CBOR data");
    Ok(value)
}
fn entry(v: &Cbor, key: Cbor) -> Result<&Cbor> {
    let mut hits = v
        .as_map()
        .context("expected CBOR map")?
        .iter()
        .filter(|(k, _)| *k == key);
    let val = &hits.next().context("missing CBOR field")?.1;
    ensure!(hits.next().is_none(), "duplicate CBOR field");
    Ok(val)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    r#type: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
}
fn client(encoded: &str, kind: &str, challenge: &str, origin: &str) -> Result<Vec<u8>> {
    let bytes = B64.decode(encoded)?;
    let c: ClientData = serde_json::from_slice(&bytes)?;
    ensure!(
        c.r#type == kind && c.challenge == challenge && c.origin == origin && !c.cross_origin,
        "invalid WebAuthn ceremony, challenge or origin"
    );
    Ok(bytes)
}
fn auth_data(data: &[u8], registration: bool) -> Result<u32> {
    ensure!(
        data.len() >= 37 && data[..32] == Sha256::digest(b"localhost")[..],
        "invalid RP ID hash"
    );
    let flags = data[32];
    ensure!(flags & 5 == 5, "user presence and verification required");
    ensure!(
        (flags & 0x40 != 0) == registration && flags & 0x80 == 0,
        "unexpected attested data or extensions"
    );
    Ok(u32::from_be_bytes(data[33..37].try_into()?))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Registration {
    pub raw_id: String,
    #[serde(rename = "clientDataJSON", alias = "clientDataJson")]
    pub client_data_json: String,
    pub attestation_object: String,
}
pub fn enroll(r: Registration, challenge: &str, origin: &str, note: String) -> Result<()> {
    client(&r.client_data_json, "webauthn.create", challenge, origin)?;
    let obj = cbor(&B64.decode(r.attestation_object)?)?;
    ensure!(
        entry(&obj, "fmt".into())?.as_text() == Some("none")
            && entry(&obj, "attStmt".into())?
                .as_map()
                .is_some_and(Vec::is_empty),
        "expected none attestation"
    );
    let data = entry(&obj, "authData".into())?
        .as_bytes()
        .context("missing authenticator data")?;
    let sign_count = auth_data(data, true)?;
    ensure!(data.len() >= 55, "truncated credential");
    let len = u16::from_be_bytes(data[53..55].try_into()?) as usize;
    ensure!(
        (1..=1023).contains(&len)
            && data.len() > 55 + len
            && r.raw_id == B64.encode(&data[55..55 + len]),
        "credential ID mismatch"
    );
    let key = cbor(&data[55 + len..])?;
    for (label, expected) in [(1, 2), (3, -7), (-1, 1)] {
        ensure!(
            entry(&key, label.into())? == &Cbor::from(expected),
            "expected COSE EC2 / ES256 / P-256"
        );
    }
    let mut point = vec![4];
    for field in [-2, -3] {
        let coord = entry(&key, field.into())?
            .as_bytes()
            .context("missing coordinate")?;
        ensure!(coord.len() == 32, "invalid P-256 coordinate");
        point.extend(coord);
    }
    VerifyingKey::from_sec1_bytes(&point)?;
    update(|keys| {
        ensure!(
            !keys.iter().any(|k| k.credential_id == r.raw_id),
            "credential already registered"
        );
        keys.push(Credential {
            credential_id: r.raw_id,
            public_key: B64.encode(point),
            sign_count,
            note,
        });
        Ok(())
    })
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assertion {
    pub credential_id: String,
    pub challenge: String,
    #[serde(rename = "clientDataJSON", alias = "clientDataJson")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: Option<String>,
}
#[derive(Default)]
pub(crate) struct Challenges(HashMap<String, Pending>);
struct Pending {
    until: Instant,
    binding: String,
    allowed: Vec<String>,
}
impl Challenges {
    pub fn issue(&mut self, binding: &str) -> Result<Value> {
        self.0.retain(|_, entry| entry.until > Instant::now());
        ensure!(self.0.len() < 1024, "too many outstanding challenges");
        let keys = credentials()?;
        ensure!(!keys.is_empty(), "no enrolled passkeys");
        let mut h = Sha256::new();
        h.update(random()?);
        h.update(binding.as_bytes());
        let challenge = B64.encode(h.finalize());
        self.0.insert(
            challenge.clone(),
            Pending {
                until: Instant::now() + Duration::from_secs(90),
                binding: binding.into(),
                allowed: keys.iter().map(|k| k.credential_id.clone()).collect(),
            },
        );
        Ok(
            json!({"challenge":challenge,"rpId":"localhost","userVerification":"required","timeout":90000,
            "allowCredentials":keys.iter().map(|k|json!({"type":"public-key","id":k.credential_id})).collect::<Vec<_>>()}),
        )
    }
    pub fn verify(&mut self, a: Assertion, binding: &str, origin: &str) -> Result<()> {
        let pending = self
            .0
            .remove(&a.challenge)
            .context("unknown or consumed challenge")?;
        ensure!(
            pending.until > Instant::now()
                && binding == pending.binding
                && pending.allowed.contains(&a.credential_id),
            "expired or mismatched proposal challenge"
        );
        let bytes = client(&a.client_data_json, "webauthn.get", &a.challenge, origin)?;
        if let Some(handle) = a.user_handle {
            ensure!(
                handle == B64.encode(b"warden-human"),
                "unexpected user handle"
            );
        }
        let mut data = B64.decode(a.authenticator_data)?;
        let count = auth_data(&data, false)?;
        ensure!(data.len() == 37, "trailing authenticator data");
        data.extend(Sha256::digest(bytes));
        let signature = Signature::from_der(&B64.decode(a.signature)?)?;
        update(|keys| {
            let Some(k) = keys.iter_mut().find(|k| k.credential_id == a.credential_id) else {
                bail!("unknown or revoked credential")
            };
            VerifyingKey::from_sec1_bytes(&B64.decode(&k.public_key)?)?
                .verify(&data, &signature)?;
            ensure!(
                count > k.sign_count || (count == 0 && k.sign_count == 0),
                "authenticator counter did not advance"
            );
            k.sign_count = count;
            Ok(())
        })
    }
}
