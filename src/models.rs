use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::str::FromStr;

// OAuth2 Token Response
#[derive(Clone, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub expires_in: i64,
    pub token_type: String,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
    #[serde(alias = "Key", alias = "key")]
    pub key: Option<String>,
    #[serde(alias = "PrivateKey", alias = "privateKey")]
    pub private_key: Option<String>,
    #[serde(alias = "Kdf", alias = "kdf")]
    pub kdf: Option<u8>,
    #[serde(alias = "KdfIterations", alias = "kdfIterations")]
    pub kdf_iterations: Option<u32>,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let refresh_token = self.refresh_token.as_ref().map(|_| "[REDACTED]");
        let key = self.key.as_ref().map(|_| "[REDACTED]");
        let private_key = self.private_key.as_ref().map(|_| "[REDACTED]");

        f.debug_struct("TokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .field("token_type", &self.token_type)
            .field("refresh_token", &refresh_token)
            .field("scope", &self.scope)
            .field("key", &key)
            .field("private_key", &private_key)
            .field("kdf", &self.kdf)
            .field("kdf_iterations", &self.kdf_iterations)
            .finish()
    }
}

impl Drop for TokenResponse {
    fn drop(&mut self) {
        use zeroize::Zeroize;

        self.access_token.zeroize();
        if let Some(value) = &mut self.refresh_token {
            value.zeroize();
        }
        if let Some(value) = &mut self.key {
            value.zeroize();
        }
        if let Some(value) = &mut self.private_key {
            value.zeroize();
        }
    }
}

// Sync Response - contains all vault data
#[derive(Debug, Clone, Deserialize)]
pub struct SyncResponse {
    #[serde(alias = "Ciphers", alias = "ciphers")]
    pub ciphers: Vec<Cipher>,
    #[serde(alias = "Folders", alias = "folders")]
    pub folders: Vec<Folder>,
    #[serde(alias = "Collections", alias = "collections", default)]
    pub collections: Vec<Collection>,
    #[serde(alias = "Profile", alias = "profile")]
    pub profile: Profile,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CipherListResponse {
    #[serde(alias = "Data", alias = "data", default)]
    pub data: Vec<Cipher>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Organization {
    #[serde(alias = "Id", alias = "id")]
    pub id: String,
    #[serde(alias = "Name", alias = "name")]
    pub name: Option<String>,
    #[serde(alias = "Key", alias = "key")]
    pub key: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Profile {
    #[serde(alias = "Id", alias = "id")]
    pub id: String,
    #[serde(alias = "Email", alias = "email")]
    pub email: String,
    #[serde(alias = "Name", alias = "name")]
    pub name: Option<String>,
    #[serde(alias = "Key", alias = "key")]
    pub key: Option<String>,
    #[serde(alias = "PrivateKey", alias = "privateKey")]
    pub private_key: Option<String>,
    #[serde(alias = "Organizations", alias = "organizations", default)]
    pub organizations: Vec<Organization>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Folder {
    #[serde(alias = "Id", alias = "id")]
    pub id: String,
    #[serde(alias = "Name", alias = "name")]
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Collection {
    #[serde(alias = "Id", alias = "id")]
    pub id: String,
    #[serde(alias = "Name", alias = "name")]
    pub name: String,
    #[serde(alias = "OrganizationId", alias = "organizationId")]
    pub organization_id: String,
}

// Cipher types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherType {
    Login = 1,
    SecureNote = 2,
    Card = 3,
    Identity = 4,
    SshKey = 5,
}

impl std::fmt::Display for CipherType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CipherType::Login => write!(f, "login"),
            CipherType::SecureNote => write!(f, "note"),
            CipherType::Card => write!(f, "card"),
            CipherType::Identity => write!(f, "identity"),
            CipherType::SshKey => write!(f, "ssh"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid cipher type")]
pub struct ParseCipherTypeError;

impl FromStr for CipherType {
    type Err = ParseCipherTypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            _ if s.eq_ignore_ascii_case("login") || s == "1" => Ok(CipherType::Login),
            _ if s.eq_ignore_ascii_case("note")
                || s.eq_ignore_ascii_case("securenote")
                || s == "2" =>
            {
                Ok(CipherType::SecureNote)
            }
            _ if s.eq_ignore_ascii_case("card") || s == "3" => Ok(CipherType::Card),
            _ if s.eq_ignore_ascii_case("identity") || s == "4" => Ok(CipherType::Identity),
            _ if s.eq_ignore_ascii_case("ssh")
                || s.eq_ignore_ascii_case("sshkey")
                || s == "5"
                || s == "6" =>
            {
                Ok(CipherType::SshKey)
            }
            _ => Err(ParseCipherTypeError),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Cipher {
    #[serde(alias = "Id", alias = "id")]
    pub id: String,
    #[serde(alias = "Type", alias = "type")]
    pub r#type: u8,
    #[serde(alias = "OrganizationId", alias = "organizationId")]
    pub organization_id: Option<String>,
    #[serde(alias = "Key", alias = "key")]
    pub key: Option<String>,
    #[serde(alias = "RevisionDate", alias = "revisionDate")]
    pub revision_date: Option<String>,
    #[serde(alias = "Favorite", alias = "favorite")]
    pub favorite: Option<bool>,
    #[serde(alias = "Reprompt", alias = "reprompt")]
    pub reprompt: Option<i32>,
    #[serde(alias = "Name", alias = "name")]
    pub name: Option<String>,
    #[serde(alias = "Notes", alias = "notes")]
    pub notes: Option<String>,
    #[serde(alias = "FolderId", alias = "folderId")]
    pub folder_id: Option<String>,
    #[serde(alias = "Login", alias = "login")]
    pub login: Option<LoginData>,
    #[serde(alias = "Card", alias = "card")]
    pub card: Option<CardData>,
    #[serde(alias = "Identity", alias = "identity")]
    pub identity: Option<IdentityData>,
    #[serde(alias = "SecureNote", alias = "secureNote")]
    pub secure_note: Option<SecureNoteData>,
    #[serde(alias = "SshKey", alias = "sshKey")]
    pub ssh_key: Option<SshKeyData>,
    #[serde(alias = "CollectionIds", alias = "collectionIds", default)]
    pub collection_ids: Vec<String>,
    #[serde(alias = "Fields", alias = "fields")]
    pub fields: Option<Vec<FieldData>>,
    // Handle nested data structure (Vaultwarden format)
    #[serde(alias = "Data", alias = "data")]
    pub data: Option<CipherData>,
    #[serde(alias = "DeletedDate", alias = "deletedDate")]
    pub deleted_date: Option<String>,
    #[serde(alias = "PasswordHistory", alias = "passwordHistory")]
    pub password_history: Option<Vec<Value>>,
}

// Nested cipher data (Vaultwarden returns data in this nested format)
#[derive(Debug, Clone, Deserialize)]
pub struct CipherData {
    #[serde(alias = "Name", alias = "name")]
    pub name: Option<String>,
    #[serde(alias = "Notes", alias = "notes")]
    pub notes: Option<String>,
    #[serde(alias = "Username", alias = "username")]
    pub username: Option<String>,
    #[serde(alias = "Password", alias = "password")]
    pub password: Option<String>,
    #[serde(alias = "Totp", alias = "totp")]
    pub totp: Option<String>,
    #[serde(alias = "Uri", alias = "uri")]
    pub uri: Option<String>,
    #[serde(alias = "Uris", alias = "uris")]
    pub uris: Option<Vec<UriData>>,
    #[serde(alias = "Fields", alias = "fields")]
    pub fields: Option<Vec<FieldData>>,
}

impl Cipher {
    pub fn cipher_type(&self) -> Option<CipherType> {
        if self.ssh_key.is_some() {
            return Some(CipherType::SshKey);
        }

        match self.r#type {
            1 => Some(CipherType::Login),
            2 => Some(CipherType::SecureNote),
            3 => Some(CipherType::Card),
            4 => Some(CipherType::Identity),
            5 => Some(CipherType::SshKey),
            6 => Some(CipherType::SshKey), // Some versions use type 6
            _ => None,
        }
    }

    fn resolve_field<'a>(
        &'a self,
        direct: Option<&'a str>,
        nested: impl FnOnce(&'a CipherData) -> Option<&'a str>,
    ) -> Option<&'a str> {
        direct.or_else(|| self.data.as_ref().and_then(nested))
    }

    // Get the name from either direct field or nested data
    pub fn get_name(&self) -> Option<&str> {
        self.resolve_field(self.name.as_deref(), |d| d.name.as_deref())
    }

    // Get username from login or nested data
    pub fn get_username(&self) -> Option<&str> {
        self.resolve_field(
            self.login.as_ref().and_then(|l| l.username.as_deref()),
            |d| d.username.as_deref(),
        )
    }

    // Get password from login or nested data
    pub fn get_password(&self) -> Option<&str> {
        self.resolve_field(
            self.login.as_ref().and_then(|l| l.password.as_deref()),
            |d| d.password.as_deref(),
        )
    }

    // Get URI from login or nested data
    pub fn get_uri(&self) -> Option<&str> {
        self.get_all_uris().into_iter().next()
    }

    pub fn is_deleted(&self) -> bool {
        self.deleted_date
            .as_deref()
            .is_some_and(|date| !date.trim().is_empty())
    }

    pub fn get_all_uris(&self) -> Vec<&str> {
        fn push_unique<'a>(uris: &mut Vec<&'a str>, uri: Option<&'a str>) {
            if let Some(uri) = uri
                && !uri.trim().is_empty()
                && !uris.contains(&uri)
            {
                uris.push(uri);
            }
        }

        let mut uris = Vec::new();
        if let Some(login_uris) = self.login.as_ref().and_then(|login| login.uris.as_ref()) {
            for entry in login_uris {
                push_unique(&mut uris, entry.uri.as_deref());
            }
        }

        if uris.is_empty()
            && let Some(data) = self.data.as_ref()
        {
            push_unique(&mut uris, data.uri.as_deref());
            if let Some(data_uris) = data.uris.as_ref() {
                for entry in data_uris {
                    push_unique(&mut uris, entry.uri.as_deref());
                }
            }
        }

        uris
    }

    pub fn get_totp(&self) -> Option<&str> {
        self.login
            .as_ref()
            .and_then(|login| login.totp.as_deref())
            .or_else(|| self.data.as_ref().and_then(|data| data.totp.as_deref()))
    }

    // Get notes
    pub fn get_notes(&self) -> Option<&str> {
        self.resolve_field(self.notes.as_deref(), |d| d.notes.as_deref())
    }

    // Get fields
    pub fn get_fields(&self) -> Option<&Vec<FieldData>> {
        self.fields
            .as_ref()
            .or_else(|| self.data.as_ref().and_then(|d| d.fields.as_ref()))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginData {
    #[serde(alias = "Username", alias = "username")]
    pub username: Option<String>,
    #[serde(alias = "Password", alias = "password")]
    pub password: Option<String>,
    #[serde(alias = "Totp", alias = "totp")]
    pub totp: Option<String>,
    #[serde(alias = "Uris", alias = "uris")]
    pub uris: Option<Vec<UriData>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UriData {
    #[serde(alias = "Uri", alias = "uri")]
    pub uri: Option<String>,
    #[serde(alias = "Match", alias = "match")]
    pub r#match: Option<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CardData {
    #[serde(alias = "CardholderName", alias = "cardholderName")]
    pub cardholder_name: Option<String>,
    #[serde(alias = "Brand", alias = "brand")]
    pub brand: Option<String>,
    #[serde(alias = "Number", alias = "number")]
    pub number: Option<String>,
    #[serde(alias = "ExpMonth", alias = "expMonth")]
    pub exp_month: Option<String>,
    #[serde(alias = "ExpYear", alias = "expYear")]
    pub exp_year: Option<String>,
    #[serde(alias = "Code", alias = "code")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IdentityData {
    #[serde(alias = "Title", alias = "title")]
    pub title: Option<String>,
    #[serde(alias = "FirstName", alias = "firstName")]
    pub first_name: Option<String>,
    #[serde(alias = "MiddleName", alias = "middleName")]
    pub middle_name: Option<String>,
    #[serde(alias = "LastName", alias = "lastName")]
    pub last_name: Option<String>,
    #[serde(alias = "Email", alias = "email")]
    pub email: Option<String>,
    #[serde(alias = "Phone", alias = "phone")]
    pub phone: Option<String>,
    #[serde(alias = "Company", alias = "company")]
    pub company: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SecureNoteData {
    #[serde(alias = "Type", alias = "type")]
    pub r#type: Option<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SshKeyData {
    #[serde(alias = "PrivateKey", alias = "privateKey")]
    pub private_key: Option<String>,
    #[serde(alias = "PublicKey", alias = "publicKey")]
    pub public_key: Option<String>,
    #[serde(
        alias = "KeyFingerprint",
        alias = "keyFingerprint",
        alias = "Fingerprint",
        alias = "fingerprint"
    )]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FieldData {
    #[serde(alias = "Name", alias = "name")]
    pub name: Option<String>,
    #[serde(alias = "Value", alias = "value")]
    pub value: Option<String>,
    #[serde(alias = "Type", alias = "type")]
    pub r#type: u8, // 0=Text, 1=Hidden, 2=Boolean, 3=Linked
}

#[derive(Debug, Clone, Serialize)]
pub struct CardOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentityOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
}

// Simplified cipher output for display (decrypted)
#[derive(Debug, Clone, Serialize)]
pub struct CipherOutput {
    pub id: String,
    #[serde(rename = "type")]
    pub cipher_type: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card: Option<CardOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<FieldOutput>>,
    // SSH key fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FieldOutput {
    pub name: String,
    pub value: String,
    pub hidden: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct WriteInputV1 {
    #[serde(rename = "type")]
    pub item_type: String,
    pub name: String,
    pub notes: Option<String>,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub collection_ids: Option<Vec<String>>,
    pub favorite: Option<bool>,
    pub reprompt: Option<i32>,
    pub fields: Option<Vec<WriteFieldV1>>,
    pub login: Option<WriteLoginV1>,
    pub note: Option<WriteNoteV1>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct WriteFieldV1 {
    pub name: String,
    pub value: Option<String>,
    #[serde(default)]
    pub field_type: Option<u8>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct WriteLoginV1 {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Option<Vec<WriteUriV1>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct WriteUriV1 {
    pub uri: String,
    pub r#match: Option<u8>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct WriteNoteV1 {
    #[serde(default)]
    pub secure_note_type: Option<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WriteCommandSuccess {
    pub ok: bool,
    pub operation: String,
    pub id: String,
    pub revision_date: Option<String>,
    pub organization_id: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WriteCommandErrorEnvelope {
    pub ok: bool,
    pub error: WriteCommandErrorBody,
}

#[derive(Debug, Clone, Serialize)]
pub struct WriteCommandErrorBody {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub action: String,
}

pub type WriteCipherPayload = Value;

#[cfg(test)]
mod tests {
    use super::*;

    // CipherType tests
    mod cipher_type_tests {
        use super::*;

        #[test]
        fn test_cipher_type_display() {
            assert_eq!(CipherType::Login.to_string(), "login");
            assert_eq!(CipherType::SecureNote.to_string(), "note");
            assert_eq!(CipherType::Card.to_string(), "card");
            assert_eq!(CipherType::Identity.to_string(), "identity");
            assert_eq!(CipherType::SshKey.to_string(), "ssh");
        }

        #[test]
        fn test_cipher_type_from_str_login() {
            assert_eq!(CipherType::from_str("login"), Ok(CipherType::Login));
            assert_eq!(CipherType::from_str("LOGIN"), Ok(CipherType::Login));
            assert_eq!(CipherType::from_str("Login"), Ok(CipherType::Login));
            assert_eq!(CipherType::from_str("1"), Ok(CipherType::Login));
        }

        #[test]
        fn test_cipher_type_from_str_note() {
            assert_eq!(CipherType::from_str("note"), Ok(CipherType::SecureNote));
            assert_eq!(CipherType::from_str("NOTE"), Ok(CipherType::SecureNote));
            assert_eq!(
                CipherType::from_str("securenote"),
                Ok(CipherType::SecureNote)
            );
            assert_eq!(
                CipherType::from_str("SecureNote"),
                Ok(CipherType::SecureNote)
            );
            assert_eq!(CipherType::from_str("2"), Ok(CipherType::SecureNote));
        }

        #[test]
        fn test_cipher_type_from_str_card() {
            assert_eq!(CipherType::from_str("card"), Ok(CipherType::Card));
            assert_eq!(CipherType::from_str("CARD"), Ok(CipherType::Card));
            assert_eq!(CipherType::from_str("Card"), Ok(CipherType::Card));
            assert_eq!(CipherType::from_str("3"), Ok(CipherType::Card));
        }

        #[test]
        fn test_cipher_type_from_str_identity() {
            assert_eq!(CipherType::from_str("identity"), Ok(CipherType::Identity));
            assert_eq!(CipherType::from_str("IDENTITY"), Ok(CipherType::Identity));
            assert_eq!(CipherType::from_str("Identity"), Ok(CipherType::Identity));
            assert_eq!(CipherType::from_str("4"), Ok(CipherType::Identity));
        }

        #[test]
        fn test_cipher_type_from_str_ssh() {
            assert_eq!(CipherType::from_str("ssh"), Ok(CipherType::SshKey));
            assert_eq!(CipherType::from_str("SSH"), Ok(CipherType::SshKey));
            assert_eq!(CipherType::from_str("Ssh"), Ok(CipherType::SshKey));
            assert_eq!(CipherType::from_str("sshkey"), Ok(CipherType::SshKey));
            assert_eq!(CipherType::from_str("sshKey"), Ok(CipherType::SshKey));
            assert_eq!(CipherType::from_str("5"), Ok(CipherType::SshKey));
            assert_eq!(CipherType::from_str("6"), Ok(CipherType::SshKey));
        }

        #[test]
        fn test_cipher_type_from_str_invalid() {
            assert!(CipherType::from_str("invalid").is_err());
            assert!(CipherType::from_str("").is_err());
            assert!(CipherType::from_str("0").is_err());
            assert!(CipherType::from_str("7").is_err());
            assert!(CipherType::from_str("password").is_err());
        }

        #[test]
        fn test_cipher_type_values() {
            assert_eq!(CipherType::Login as u8, 1);
            assert_eq!(CipherType::SecureNote as u8, 2);
            assert_eq!(CipherType::Card as u8, 3);
            assert_eq!(CipherType::Identity as u8, 4);
            assert_eq!(CipherType::SshKey as u8, 5);
        }
    }

    // Cipher tests
    mod cipher_tests {
        use super::*;

        fn create_test_cipher() -> Cipher {
            Cipher {
                id: "test-id".to_string(),
                r#type: 1,
                organization_id: None,
                key: None,
                revision_date: None,
                favorite: None,
                reprompt: None,
                name: Some("encrypted-name".to_string()),
                notes: Some("encrypted-notes".to_string()),
                folder_id: None,
                deleted_date: None,
                password_history: None,
                collection_ids: Vec::new(),
                login: Some(LoginData {
                    username: Some("encrypted-username".to_string()),
                    password: Some("encrypted-password".to_string()),
                    totp: None,
                    uris: Some(vec![UriData {
                        uri: Some("encrypted-uri".to_string()),
                        r#match: None,
                    }]),
                }),
                card: None,
                identity: None,
                secure_note: None,
                ssh_key: None,
                fields: Some(vec![FieldData {
                    name: Some("field-name".to_string()),
                    value: Some("field-value".to_string()),
                    r#type: 0,
                }]),
                data: None,
            }
        }

        fn create_cipher_with_nested_data() -> Cipher {
            Cipher {
                id: "test-id".to_string(),
                r#type: 1,
                organization_id: None,
                key: None,
                revision_date: None,
                favorite: None,
                reprompt: None,
                name: None,
                notes: None,
                folder_id: None,
                deleted_date: None,
                password_history: None,
                collection_ids: Vec::new(),
                login: None,
                card: None,
                identity: None,
                secure_note: None,
                ssh_key: None,
                fields: None,
                data: Some(CipherData {
                    name: Some("nested-name".to_string()),
                    notes: Some("nested-notes".to_string()),
                    username: Some("nested-username".to_string()),
                    password: Some("nested-password".to_string()),
                    totp: None,
                    uri: Some("nested-uri".to_string()),
                    uris: None,
                    fields: Some(vec![FieldData {
                        name: Some("nested-field".to_string()),
                        value: Some("nested-value".to_string()),
                        r#type: 1,
                    }]),
                }),
            }
        }

        #[test]
        fn test_cipher_type_method() {
            let mut cipher = create_test_cipher();

            cipher.r#type = 1;
            assert_eq!(cipher.cipher_type(), Some(CipherType::Login));

            cipher.ssh_key = Some(SshKeyData {
                private_key: Some("encrypted-private-key".to_string()),
                public_key: Some("encrypted-public-key".to_string()),
                fingerprint: Some("encrypted-fingerprint".to_string()),
            });
            assert_eq!(cipher.cipher_type(), Some(CipherType::SshKey));
            cipher.ssh_key = None;

            cipher.r#type = 2;
            assert_eq!(cipher.cipher_type(), Some(CipherType::SecureNote));

            cipher.r#type = 3;
            assert_eq!(cipher.cipher_type(), Some(CipherType::Card));

            cipher.r#type = 4;
            assert_eq!(cipher.cipher_type(), Some(CipherType::Identity));

            cipher.r#type = 5;
            assert_eq!(cipher.cipher_type(), Some(CipherType::SshKey));

            cipher.r#type = 6;
            assert_eq!(cipher.cipher_type(), Some(CipherType::SshKey));

            cipher.r#type = 99;
            assert_eq!(cipher.cipher_type(), None);
        }

        #[test]
        fn test_get_name_from_direct_field() {
            let cipher = create_test_cipher();
            assert_eq!(cipher.get_name(), Some("encrypted-name"));
        }

        #[test]
        fn test_get_name_from_nested_data() {
            let cipher = create_cipher_with_nested_data();
            assert_eq!(cipher.get_name(), Some("nested-name"));
        }

        #[test]
        fn test_get_name_prefers_direct_over_nested() {
            let mut cipher = create_cipher_with_nested_data();
            cipher.name = Some("direct-name".to_string());
            assert_eq!(cipher.get_name(), Some("direct-name"));
        }

        #[test]
        fn test_get_name_none() {
            let cipher = Cipher {
                id: "test".to_string(),
                r#type: 1,
                organization_id: None,
                key: None,
                revision_date: None,
                favorite: None,
                reprompt: None,
                name: None,
                notes: None,
                folder_id: None,
                deleted_date: None,
                password_history: None,
                collection_ids: Vec::new(),
                login: None,
                card: None,
                identity: None,
                secure_note: None,
                ssh_key: None,
                fields: None,
                data: None,
            };
            assert_eq!(cipher.get_name(), None);
        }

        #[test]
        fn test_get_username_from_login() {
            let cipher = create_test_cipher();
            assert_eq!(cipher.get_username(), Some("encrypted-username"));
        }

        #[test]
        fn test_get_username_from_nested_data() {
            let cipher = create_cipher_with_nested_data();
            assert_eq!(cipher.get_username(), Some("nested-username"));
        }

        #[test]
        fn test_get_password_from_login() {
            let cipher = create_test_cipher();
            assert_eq!(cipher.get_password(), Some("encrypted-password"));
        }

        #[test]
        fn test_get_password_from_nested_data() {
            let cipher = create_cipher_with_nested_data();
            assert_eq!(cipher.get_password(), Some("nested-password"));
        }

        #[test]
        fn test_get_uri_from_login_uris() {
            let cipher = create_test_cipher();
            assert_eq!(cipher.get_uri(), Some("encrypted-uri"));
        }

        #[test]
        fn test_get_uri_from_nested_data_direct() {
            let cipher = create_cipher_with_nested_data();
            assert_eq!(cipher.get_uri(), Some("nested-uri"));
        }

        #[test]
        fn test_get_uri_from_nested_uris_array() {
            let cipher = Cipher {
                id: "test".to_string(),
                r#type: 1,
                organization_id: None,
                key: None,
                revision_date: None,
                favorite: None,
                reprompt: None,
                name: None,
                notes: None,
                folder_id: None,
                deleted_date: None,
                password_history: None,
                collection_ids: Vec::new(),
                login: None,
                card: None,
                identity: None,
                secure_note: None,
                ssh_key: None,
                fields: None,
                data: Some(CipherData {
                    name: None,
                    notes: None,
                    username: None,
                    password: None,
                    totp: None,
                    uri: None,
                    uris: Some(vec![UriData {
                        uri: Some("uri-from-array".to_string()),
                        r#match: None,
                    }]),
                    fields: None,
                }),
            };
            assert_eq!(cipher.get_uri(), Some("uri-from-array"));
        }

        #[test]
        fn test_get_notes_from_direct_field() {
            let cipher = create_test_cipher();
            assert_eq!(cipher.get_notes(), Some("encrypted-notes"));
        }

        #[test]
        fn test_get_notes_from_nested_data() {
            let cipher = create_cipher_with_nested_data();
            assert_eq!(cipher.get_notes(), Some("nested-notes"));
        }

        #[test]
        fn test_get_fields_from_direct() {
            let cipher = create_test_cipher();
            let fields = cipher.get_fields().unwrap();
            assert_eq!(fields.len(), 1);
            assert_eq!(fields[0].name, Some("field-name".to_string()));
        }

        #[test]
        fn test_get_fields_from_nested_data() {
            let cipher = create_cipher_with_nested_data();
            let fields = cipher.get_fields().unwrap();
            assert_eq!(fields.len(), 1);
            assert_eq!(fields[0].name, Some("nested-field".to_string()));
        }
    }

    // Deserialization tests
    mod deserialization_tests {
        use super::*;

        #[test]
        fn test_token_response_deserialization() {
            let json = r#"{
                "access_token": "test-token",
                "expires_in": 3600,
                "token_type": "Bearer",
                "refresh_token": "refresh-token",
                "Key": "encrypted-key",
                "KdfIterations": 600000
            }"#;

            let response: TokenResponse = serde_json::from_str(json).unwrap();
            assert_eq!(response.access_token, "test-token");
            assert_eq!(response.expires_in, 3600);
            assert_eq!(response.token_type, "Bearer");
            assert_eq!(response.refresh_token, Some("refresh-token".to_string()));
            assert_eq!(response.key, Some("encrypted-key".to_string()));
            assert_eq!(response.kdf_iterations, Some(600000));
        }

        #[test]
        fn test_token_response_lowercase_aliases() {
            let json = r#"{
                "access_token": "test-token",
                "expires_in": 3600,
                "token_type": "Bearer",
                "key": "encrypted-key",
                "kdfIterations": 100000
            }"#;

            let response: TokenResponse = serde_json::from_str(json).unwrap();
            assert_eq!(response.key, Some("encrypted-key".to_string()));
            assert_eq!(response.kdf_iterations, Some(100000));
        }

        #[test]
        fn test_cipher_deserialization_with_login() {
            let json = r#"{
                "Id": "cipher-123",
                "Type": 1,
                "Name": "My Login",
                "Login": {
                    "Username": "user@example.com",
                    "Password": "secret123",
                    "Uris": [
                        {"Uri": "https://example.com", "Match": 0}
                    ]
                }
            }"#;

            let cipher: Cipher = serde_json::from_str(json).unwrap();
            assert_eq!(cipher.id, "cipher-123");
            assert_eq!(cipher.r#type, 1);
            assert_eq!(cipher.get_name(), Some("My Login"));
            assert_eq!(cipher.get_username(), Some("user@example.com"));
            assert_eq!(cipher.get_password(), Some("secret123"));
            assert_eq!(cipher.get_uri(), Some("https://example.com"));
        }

        #[test]
        fn test_cipher_deserialization_with_nested_data() {
            let json = r#"{
                "id": "cipher-456",
                "type": 1,
                "data": {
                    "name": "Nested Login",
                    "username": "nested@example.com",
                    "password": "nestedpass",
                    "uri": "https://nested.com"
                }
            }"#;

            let cipher: Cipher = serde_json::from_str(json).unwrap();
            assert_eq!(cipher.id, "cipher-456");
            assert_eq!(cipher.get_name(), Some("Nested Login"));
            assert_eq!(cipher.get_username(), Some("nested@example.com"));
            assert_eq!(cipher.get_uri(), Some("https://nested.com"));
        }

        #[test]
        fn test_cipher_deserialization_with_organization() {
            let json = r#"{
                "Id": "cipher-789",
                "Type": 1,
                "OrganizationId": "org-123",
                "Name": "Org Item"
            }"#;

            let cipher: Cipher = serde_json::from_str(json).unwrap();
            assert_eq!(cipher.organization_id, Some("org-123".to_string()));
        }

        #[test]
        fn test_sync_response_deserialization() {
            let json = r#"{
                "Ciphers": [],
                "Folders": [],
                "Collections": [],
                "Profile": {
                    "Id": "user-123",
                    "Email": "user@example.com",
                    "Name": "Test User",
                    "Organizations": []
                }
            }"#;

            let response: SyncResponse = serde_json::from_str(json).unwrap();
            assert!(response.ciphers.is_empty());
            assert!(response.folders.is_empty());
            assert!(response.collections.is_empty());
            assert_eq!(response.profile.email, "user@example.com");
        }

        #[test]
        fn test_sync_response_with_collections() {
            let json = r#"{
                "Ciphers": [],
                "Folders": [],
                "Collections": [
                    {"Id": "col-1", "Name": "encrypted-name", "OrganizationId": "org-1"},
                    {"Id": "col-2", "Name": "encrypted-name-2", "OrganizationId": "org-1"}
                ],
                "Profile": {
                    "Id": "user-123",
                    "Email": "user@example.com",
                    "Organizations": []
                }
            }"#;

            let response: SyncResponse = serde_json::from_str(json).unwrap();
            assert_eq!(response.collections.len(), 2);
            assert_eq!(response.collections[0].id, "col-1");
            assert_eq!(response.collections[0].organization_id, "org-1");
        }

        #[test]
        fn test_cipher_with_collection_ids() {
            let json = r#"{
                "Id": "cipher-abc",
                "Type": 1,
                "OrganizationId": "org-1",
                "CollectionIds": ["col-1", "col-2"],
                "Name": "Org Item"
            }"#;

            let cipher: Cipher = serde_json::from_str(json).unwrap();
            assert_eq!(cipher.collection_ids.len(), 2);
            assert_eq!(cipher.collection_ids[0], "col-1");
            assert_eq!(cipher.collection_ids[1], "col-2");
        }

        #[test]
        fn test_profile_with_organizations() {
            let json = r#"{
                "Id": "user-123",
                "Email": "user@example.com",
                "Organizations": [
                    {"Id": "org-1", "Name": "Org One", "Key": "org-key-1"},
                    {"Id": "org-2", "Name": "Org Two", "Key": "org-key-2"}
                ]
            }"#;

            let profile: Profile = serde_json::from_str(json).unwrap();
            assert_eq!(profile.organizations.len(), 2);
            assert_eq!(profile.organizations[0].id, "org-1");
            assert_eq!(profile.organizations[1].key, Some("org-key-2".to_string()));
        }

        #[test]
        fn test_field_data_types() {
            let json = r#"[
                {"Name": "text-field", "Value": "text-value", "Type": 0},
                {"Name": "hidden-field", "Value": "hidden-value", "Type": 1},
                {"Name": "bool-field", "Value": "true", "Type": 2},
                {"Name": "linked-field", "Value": "linked", "Type": 3}
            ]"#;

            let fields: Vec<FieldData> = serde_json::from_str(json).unwrap();
            assert_eq!(fields.len(), 4);
            assert_eq!(fields[0].r#type, 0); // Text
            assert_eq!(fields[1].r#type, 1); // Hidden
            assert_eq!(fields[2].r#type, 2); // Boolean
            assert_eq!(fields[3].r#type, 3); // Linked
        }

        #[test]
        fn test_card_data_deserialization() {
            let json = r#"{
                "CardholderName": "John Doe",
                "Brand": "Visa",
                "Number": "4111111111111111",
                "ExpMonth": "12",
                "ExpYear": "2025",
                "Code": "123"
            }"#;

            let card: CardData = serde_json::from_str(json).unwrap();
            assert_eq!(card.cardholder_name, Some("John Doe".to_string()));
            assert_eq!(card.brand, Some("Visa".to_string()));
            assert_eq!(card.code, Some("123".to_string()));
        }

        #[test]
        fn test_identity_data_deserialization() {
            let json = r#"{
                "Title": "Mr",
                "FirstName": "John",
                "LastName": "Doe",
                "Email": "john@example.com",
                "Phone": "555-1234"
            }"#;

            let identity: IdentityData = serde_json::from_str(json).unwrap();
            assert_eq!(identity.title, Some("Mr".to_string()));
            assert_eq!(identity.first_name, Some("John".to_string()));
            assert_eq!(identity.email, Some("john@example.com".to_string()));
        }
    }

    mod hardening_tests {
        use super::*;

        #[test]
        fn ssh_key_fingerprint_aliases_are_deserialized() {
            for alias in ["keyFingerprint", "KeyFingerprint"] {
                let json = format!(r#"{{"{alias}":"sha256:fingerprint"}}"#);
                let key: SshKeyData = serde_json::from_str(&json).unwrap();
                assert_eq!(key.fingerprint.as_deref(), Some("sha256:fingerprint"));
            }
        }

        #[test]
        fn deleted_date_determines_soft_delete_state() {
            let mut cipher: Cipher = serde_json::from_str(r#"{"id":"id","type":1}"#).unwrap();
            assert!(!cipher.is_deleted());

            cipher.deleted_date = Some(String::new());
            assert!(!cipher.is_deleted());
            cipher.deleted_date = Some(" \t ".to_string());
            assert!(!cipher.is_deleted());
            cipher.deleted_date = Some("2026-01-02T03:04:05Z".to_string());
            assert!(cipher.is_deleted());
        }

        #[test]
        fn all_uris_preserve_order_and_remove_duplicates() {
            let cipher: Cipher = serde_json::from_str(
                r#"{
                    "id":"id",
                    "type":1,
                    "login":{"uris":[
                        {"uri":"https://one.example"},
                        {"uri":""},
                        {"uri":"https://two.example"},
                        {"uri":"https://one.example"}
                    ]}
                }"#,
            )
            .unwrap();
            assert_eq!(
                cipher.get_all_uris(),
                vec!["https://one.example", "https://two.example"]
            );

            let nested: Cipher = serde_json::from_str(
                r#"{
                    "id":"nested",
                    "type":1,
                    "data":{
                        "uri":"https://one.example",
                        "uris":[
                            {"uri":"https://one.example"},
                            {"uri":"https://two.example"},
                            {"uri":"  "}
                        ]
                    }
                }"#,
            )
            .unwrap();
            assert_eq!(
                nested.get_all_uris(),
                vec!["https://one.example", "https://two.example"]
            );
        }

        #[test]
        fn totp_uses_direct_login_then_nested_data() {
            let direct: Cipher = serde_json::from_str(
                r#"{"id":"id","type":1,"login":{"totp":"direct"},"data":{"totp":"nested"}}"#,
            )
            .unwrap();
            assert_eq!(direct.get_totp(), Some("direct"));

            let nested: Cipher =
                serde_json::from_str(r#"{"id":"id","type":1,"data":{"totp":"nested"}}"#).unwrap();
            assert_eq!(nested.get_totp(), Some("nested"));
        }

        #[test]
        fn token_response_debug_redacts_secrets() {
            let response: TokenResponse = serde_json::from_str(
                r#"{
                    "access_token":"access-secret",
                    "expires_in":3600,
                    "token_type":"Bearer",
                    "refresh_token":"refresh-secret",
                    "key":"key-secret",
                    "privateKey":"private-secret"
                }"#,
            )
            .unwrap();
            let debug = format!("{response:?}");
            assert!(debug.contains("[REDACTED]"));
            for secret in [
                "access-secret",
                "refresh-secret",
                "key-secret",
                "private-secret",
            ] {
                assert!(!debug.contains(secret));
            }
        }
    }

    // Serialization tests
    mod serialization_tests {
        use super::*;

        #[test]
        fn test_cipher_output_serialization() {
            let output = CipherOutput {
                id: "test-id".to_string(),
                cipher_type: "login".to_string(),
                name: "Test Login".to_string(),
                folder_id: None,
                favorite: None,
                totp: None,
                card: None,
                identity: None,
                username: Some("user@example.com".to_string()),
                password: Some("secret".to_string()),
                uri: Some("https://example.com".to_string()),
                notes: None,
                fields: None,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            };

            let json = serde_json::to_string(&output).unwrap();
            assert!(json.contains("\"id\":\"test-id\""));
            assert!(json.contains("\"type\":\"login\"")); // Note: uses "type" due to rename
            assert!(json.contains("\"username\":\"user@example.com\""));
            // Notes should be skipped because it's None
            assert!(!json.contains("\"notes\""));
        }

        #[test]
        fn test_cipher_output_with_fields() {
            let output = CipherOutput {
                id: "test-id".to_string(),
                cipher_type: "login".to_string(),
                name: "Test".to_string(),
                folder_id: None,
                favorite: None,
                totp: None,
                card: None,
                identity: None,
                username: None,
                password: None,
                uri: None,
                notes: None,
                fields: Some(vec![FieldOutput {
                    name: "api-key".to_string(),
                    value: "secret-key".to_string(),
                    hidden: true,
                }]),
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            };

            let json = serde_json::to_string(&output).unwrap();
            assert!(json.contains("\"fields\""));
            assert!(json.contains("\"api-key\""));
            assert!(json.contains("\"hidden\":true"));
        }

        #[test]
        fn test_cipher_type_serialization() {
            // CipherType with repr(u8) serializes to numbers
            let cipher_type = CipherType::Login;
            let json = serde_json::to_string(&cipher_type).unwrap();
            // Should be either "Login" (string) or a number representation
            assert!(json == "\"Login\"" || json == "1");

            // Test that we can deserialize CipherType from a struct context
            // (as it comes from the API in a Cipher object)
            let cipher_json = r#"{"Id": "test", "Type": 1}"#;
            let cipher: Cipher = serde_json::from_str(cipher_json).unwrap();
            assert_eq!(cipher.cipher_type(), Some(CipherType::Login));
        }
    }
}
