//! SQLite control-plane storage (SPEC §5.4 / §5.8, M3 T2).
//!
//! Stores:
//! - Subscriptions (compiled IR snapshots)
//! - User override rules in an **independent table** (`user_override_rules`)
//!   so refreshing a subscription never overwrites user rules
//! - Manual group selections (`selections`)
//! - Chained proxy overrides (`detours`)
//! - Daily aggregated traffic statistics (`daily_traffic`).

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sync crypto error: {0}")]
    Crypto(String),
    #[error("corrupt data: {0}")]
    Corrupt(String),
}

/// Persisted subscription snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSubscription {
    pub profile_id: String,
    pub name: String,
    pub source_url: Option<String>,
    pub user_agent: Option<String>,
    pub updated_at_ms: i64,
    pub ir_json: String,
    pub raw_content: String,
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_unix: Option<i64>,
}

/// A downloaded script body (M4.15 T10). The control plane fetches
/// `script-path` URLs, keeps the last good body, and refreshes it on the
/// entry's `script-update-interval`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredScriptFile {
    pub url: String,
    /// Lower-case hex SHA-256 of `body`.
    pub sha256: String,
    pub body: Vec<u8>,
    /// When `body` was last downloaded.
    pub fetched_at_ms: i64,
    /// When a download was last tried, successful or not.
    pub checked_at_ms: i64,
    /// Why the last try failed; `None` after a success.
    pub last_error: Option<String>,
}

/// Persisted user override rule (evaluated before subscription rules on compile).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserOverrideRule {
    pub id: String,
    pub created_at_ms: i64,
    pub match_kind: String,
    pub pattern: String,
    pub action_json: String,
}

/// Daily aggregated upload/download bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DailyTraffic {
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

/// Persisted opt-in URL / Header rewrite rule (ADR-0010, M4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRewriteRule {
    pub id: String,
    pub pattern: String,
    pub action: String,
    pub replacement: Option<String>,
    pub enabled: bool,
}

/// User-written HTTP rule (M4.15, ADR-0022). The rule itself is a JSON
/// document the control plane owns (`spec_json`); storage only keeps the
/// order. `legacy_json` holds the M4.5 rewrite rule it was migrated from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHttpRule {
    pub id: String,
    /// 0-based place in the list.
    pub position: i64,
    pub enabled: bool,
    pub spec_json: String,
    #[serde(default)]
    pub legacy_json: Option<String>,
    pub created_at_ms: i64,
}

fn default_module_format() -> String {
    "surge".to_string()
}

fn default_json_object() -> String {
    "{}".to_string()
}

fn default_module_update_interval_s() -> i64 {
    86_400
}

/// Persisted Surge/Shadowrocket/QX/Loon configuration module (M4.15 T15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredModule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub source_url: Option<String>,
    pub raw_content: String,
    pub enabled: bool,
    pub updated_at_ms: i64,
    #[serde(default = "default_module_format")]
    pub format: String,
    #[serde(default)]
    pub position: i64,
    #[serde(default = "default_json_object")]
    pub arguments_json: String,
    #[serde(default = "default_json_object")]
    pub dep_hashes_json: String,
    #[serde(default = "default_module_update_interval_s")]
    pub update_interval_s: i64,
    #[serde(default)]
    pub last_update_status: Option<String>,
}

/// Persisted remote Fuse device peer (M4.16 T3, ADR-0027).
///
/// Stores ONLY the remote peer's X25519 **public** key (`public_key_b64`) and
/// metadata; the local device's X25519 private key lives exclusively in the OS
/// Keychain (SPEC §5.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredFusePeer {
    pub device_id: String,
    pub display_name: String,
    pub public_key_b64: String,
    /// `"host"` or `"client"`.
    pub role: String,
    /// Assigned virtual IPv4 inside `100.127.0.0/16` (e.g. `"100.127.0.2"`).
    pub virtual_ip: String,
    pub allow_lan_access: bool,
    pub allow_exit_node: bool,
    /// JSON array of CIDR strings advertised by this peer.
    pub lan_cidrs_json: String,
    /// Optional user-selected UDP proxy group for L3 relay fallback (Q50).
    pub relay_group: Option<String>,
    /// JSON array of static/fallback `ip:port` endpoints (e.g. from QR pairing).
    pub static_endpoints_json: String,
    /// JSON array of live LAN `ip:port` endpoints.
    pub lan_endpoints_json: String,
    /// JSON array of live WAN `ip:port` endpoints.
    pub wan_endpoints_json: String,
    /// Origin of this peer record: `"qr"`, `"cloudkit"`, or `"manual"`.
    pub source: String,
    pub updated_at_ms: i64,
}

/// Control-plane SQLite store.
pub struct Storage {
    pub(crate) conn: Connection,
}

impl Storage {
    /// Opens or creates the SQLite database at `path` and runs schema migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    /// Opens an in-memory SQLite database (for deterministic unit tests).
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StorageError> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS subscriptions (
                profile_id TEXT PRIMARY KEY,
                source_url TEXT,
                updated_at_ms INTEGER NOT NULL,
                ir_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS user_override_rules (
                id TEXT PRIMARY KEY,
                created_at_ms INTEGER NOT NULL,
                match_kind TEXT NOT NULL,
                pattern TEXT NOT NULL,
                action_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS selections (
                group_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS detours (
                node_id TEXT PRIMARY KEY,
                detour_node_id TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS daily_traffic (
                day_key TEXT PRIMARY KEY,
                upload_bytes INTEGER NOT NULL,
                download_bytes INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hosts (
                domain TEXT PRIMARY KEY,
                ip TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rewrite_rules (
                id TEXT PRIMARY KEY,
                pattern TEXT NOT NULL,
                action TEXT NOT NULL,
                replacement TEXT,
                enabled INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS http_rules (
                id TEXT PRIMARY KEY,
                position INTEGER NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                spec_json TEXT NOT NULL,
                legacy_json TEXT,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS modules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                source_url TEXT,
                raw_content TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at_ms INTEGER NOT NULL
            );

            -- M4.15 T10: downloaded script bodies, keyed by script-path URL.
            CREATE TABLE IF NOT EXISTS script_files (
                url TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                body BLOB NOT NULL,
                fetched_at_ms INTEGER NOT NULL,
                checked_at_ms INTEGER NOT NULL,
                last_error TEXT
            );

            -- M4.16 T3: authorized remote Fuse peers (public keys + endpoints only).
            CREATE TABLE IF NOT EXISTS fuse_peers (
                device_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                public_key_b64 TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'host',
                virtual_ip TEXT NOT NULL DEFAULT '',
                allow_lan_access INTEGER NOT NULL DEFAULT 0,
                allow_exit_node INTEGER NOT NULL DEFAULT 0,
                lan_cidrs_json TEXT NOT NULL DEFAULT '[]',
                relay_group TEXT,
                static_endpoints_json TEXT NOT NULL DEFAULT '[]',
                lan_endpoints_json TEXT NOT NULL DEFAULT '[]',
                wan_endpoints_json TEXT NOT NULL DEFAULT '[]',
                source TEXT NOT NULL DEFAULT 'qr',
                updated_at_ms INTEGER NOT NULL
            );
            "#,
        )?;
        // Additive migrations for existing M3 databases (ignore duplicate column errors).
        for ddl in [
            "ALTER TABLE subscriptions ADD COLUMN name TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE subscriptions ADD COLUMN user_agent TEXT",
            "ALTER TABLE subscriptions ADD COLUMN raw_content TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE subscriptions ADD COLUMN upload_bytes INTEGER",
            "ALTER TABLE subscriptions ADD COLUMN download_bytes INTEGER",
            "ALTER TABLE subscriptions ADD COLUMN total_bytes INTEGER",
            "ALTER TABLE subscriptions ADD COLUMN expire_unix INTEGER",
            "ALTER TABLE modules ADD COLUMN format TEXT NOT NULL DEFAULT 'surge'",
            "ALTER TABLE modules ADD COLUMN position INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE modules ADD COLUMN arguments_json TEXT NOT NULL DEFAULT '{}'",
            "ALTER TABLE modules ADD COLUMN dep_hashes_json TEXT NOT NULL DEFAULT '{}'",
            "ALTER TABLE modules ADD COLUMN update_interval_s INTEGER NOT NULL DEFAULT 86400",
            "ALTER TABLE modules ADD COLUMN last_update_status TEXT",
        ] {
            let _ = self.conn.execute(ddl, []);
        }
        crate::versions::init_schema(&self.conn)?;
        Ok(())
    }

    fn row_to_subscription(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredSubscription> {
        let upload: Option<i64> = row.get(7)?;
        let download: Option<i64> = row.get(8)?;
        let total: Option<i64> = row.get(9)?;
        Ok(StoredSubscription {
            profile_id: row.get(0)?,
            name: row.get(1)?,
            source_url: row.get(2)?,
            user_agent: row.get(3)?,
            updated_at_ms: row.get(4)?,
            ir_json: row.get(5)?,
            raw_content: row.get(6)?,
            upload_bytes: upload.map(|v| v.max(0) as u64),
            download_bytes: download.map(|v| v.max(0) as u64),
            total_bytes: total.map(|v| v.max(0) as u64),
            expire_unix: row.get(10)?,
        })
    }

    /// Inserts or updates a subscription IR snapshot without touching `user_override_rules`.
    pub fn save_subscription(
        &self,
        profile_id: &str,
        source_url: Option<&str>,
        updated_at_ms: i64,
        ir_json: &str,
    ) -> Result<(), StorageError> {
        let sub = StoredSubscription {
            profile_id: profile_id.to_owned(),
            name: profile_id.to_owned(),
            source_url: source_url.map(ToOwned::to_owned),
            user_agent: None,
            updated_at_ms,
            ir_json: ir_json.to_owned(),
            raw_content: String::new(),
            upload_bytes: None,
            download_bytes: None,
            total_bytes: None,
            expire_unix: None,
        };
        self.save_subscription_full(&sub)
    }

    /// Inserts or updates a full subscription record including metadata and `Subscription-Userinfo`.
    pub fn save_subscription_full(&self, sub: &StoredSubscription) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO subscriptions (
                profile_id, name, source_url, user_agent, updated_at_ms,
                ir_json, raw_content, upload_bytes, download_bytes, total_bytes, expire_unix
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(profile_id) DO UPDATE SET
                name = excluded.name,
                source_url = excluded.source_url,
                user_agent = excluded.user_agent,
                updated_at_ms = excluded.updated_at_ms,
                ir_json = excluded.ir_json,
                raw_content = excluded.raw_content,
                upload_bytes = excluded.upload_bytes,
                download_bytes = excluded.download_bytes,
                total_bytes = excluded.total_bytes,
                expire_unix = excluded.expire_unix
            "#,
            params![
                sub.profile_id,
                sub.name,
                sub.source_url,
                sub.user_agent,
                sub.updated_at_ms,
                sub.ir_json,
                sub.raw_content,
                sub.upload_bytes.map(|v| v as i64),
                sub.download_bytes.map(|v| v as i64),
                sub.total_bytes.map(|v| v as i64),
                sub.expire_unix,
            ],
        )?;
        Ok(())
    }

    /// Loads a subscription by `profile_id`.
    pub fn load_subscription(
        &self,
        profile_id: &str,
    ) -> Result<Option<StoredSubscription>, StorageError> {
        self.conn
            .query_row(
                "SELECT profile_id, name, source_url, user_agent, updated_at_ms, ir_json, raw_content, upload_bytes, download_bytes, total_bytes, expire_unix FROM subscriptions WHERE profile_id = ?1",
                params![profile_id],
                Self::row_to_subscription,
            )
            .optional()
            .map_err(StorageError::from)
    }

    /// Loads the most recently updated subscription, if any.
    pub fn load_latest_subscription(&self) -> Result<Option<StoredSubscription>, StorageError> {
        self.conn
            .query_row(
                "SELECT profile_id, name, source_url, user_agent, updated_at_ms, ir_json, raw_content, upload_bytes, download_bytes, total_bytes, expire_unix FROM subscriptions ORDER BY updated_at_ms DESC LIMIT 1",
                [],
                Self::row_to_subscription,
            )
            .optional()
            .map_err(StorageError::from)
    }

    /// Lists all saved subscriptions ordered by most recently updated first.
    pub fn list_subscriptions(&self) -> Result<Vec<StoredSubscription>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT profile_id, name, source_url, user_agent, updated_at_ms, ir_json, raw_content, upload_bytes, download_bytes, total_bytes, expire_unix FROM subscriptions ORDER BY updated_at_ms DESC, profile_id ASC",
        )?;
        let rows = stmt.query_map([], Self::row_to_subscription)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Deletes a subscription by `profile_id`. Returns true if a row was removed.
    pub fn delete_subscription(&self, profile_id: &str) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            "DELETE FROM subscriptions WHERE profile_id = ?1",
            params![profile_id],
        )?;
        Ok(n > 0)
    }

    /// Reads a key-value control-plane setting (e.g. `routing_mode`, `active_profile_id`).
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        self.conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(StorageError::from)
    }

    /// Persists a key-value control-plane setting.
    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO settings (key, value)
            VALUES (?1, ?2)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            "#,
            params![key, value],
        )?;
        Ok(())
    }

    /// Removes a key-value setting (no-op when absent).
    pub fn delete_setting(&self, key: &str) -> Result<(), StorageError> {
        self.conn
            .execute("DELETE FROM settings WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Inserts a user override rule into the independent `user_override_rules` table.
    pub fn insert_user_override_rule(&self, rule: &UserOverrideRule) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO user_override_rules (id, created_at_ms, match_kind, pattern, action_json)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(id) DO UPDATE SET
                created_at_ms = excluded.created_at_ms,
                match_kind = excluded.match_kind,
                pattern = excluded.pattern,
                action_json = excluded.action_json
            "#,
            params![
                rule.id,
                rule.created_at_ms,
                rule.match_kind,
                rule.pattern,
                rule.action_json
            ],
        )?;
        Ok(())
    }

    /// Lists all user override rules ordered newest-first (highest priority first).
    pub fn list_user_override_rules(&self) -> Result<Vec<UserOverrideRule>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, created_at_ms, match_kind, pattern, action_json FROM user_override_rules ORDER BY created_at_ms DESC, id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(UserOverrideRule {
                id: row.get(0)?,
                created_at_ms: row.get(1)?,
                match_kind: row.get(2)?,
                pattern: row.get(3)?,
                action_json: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Deletes a user override rule by ID.
    pub fn delete_user_override_rule(&self, id: &str) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM user_override_rules WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    /// Persists a manual group selection.
    pub fn set_selection(
        &self,
        group_id: &str,
        node_id: &str,
        updated_at_ms: i64,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO selections (group_id, node_id, updated_at_ms)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(group_id) DO UPDATE SET
                node_id = excluded.node_id,
                updated_at_ms = excluded.updated_at_ms
            "#,
            params![group_id, node_id, updated_at_ms],
        )?;
        Ok(())
    }

    /// Loads all persisted manual group selections.
    pub fn list_selections(&self) -> Result<HashMap<String, String>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT group_id, node_id FROM selections")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut map = HashMap::new();
        for r in rows {
            let (g, n) = r?;
            map.insert(g, n);
        }
        Ok(map)
    }

    /// Sets or clears a node's chained proxy `detour_node_id`.
    pub fn set_detour(
        &self,
        node_id: &str,
        detour_node_id: Option<&str>,
    ) -> Result<(), StorageError> {
        match detour_node_id {
            Some(target) => {
                self.conn.execute(
                    r#"
                    INSERT INTO detours (node_id, detour_node_id)
                    VALUES (?1, ?2)
                    ON CONFLICT(node_id) DO UPDATE SET detour_node_id = excluded.detour_node_id
                    "#,
                    params![node_id, target],
                )?;
            }
            None => {
                self.conn
                    .execute("DELETE FROM detours WHERE node_id = ?1", params![node_id])?;
            }
        }
        Ok(())
    }

    /// Lists all persisted `detour` overrides.
    pub fn list_detours(&self) -> Result<HashMap<String, String>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT node_id, detour_node_id FROM detours")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut map = HashMap::new();
        for r in rows {
            let (n, d) = r?;
            map.insert(n, d);
        }
        Ok(map)
    }

    /// Atomically adds upload/download byte deltas to a daily traffic bucket (`YYYY-MM-DD`).
    pub fn add_daily_traffic(
        &self,
        day_key: &str,
        upload_delta: u64,
        download_delta: u64,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO daily_traffic (day_key, upload_bytes, download_bytes)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(day_key) DO UPDATE SET
                upload_bytes = daily_traffic.upload_bytes + excluded.upload_bytes,
                download_bytes = daily_traffic.download_bytes + excluded.download_bytes
            "#,
            params![day_key, upload_delta as i64, download_delta as i64],
        )?;
        Ok(())
    }

    /// Reads accumulated traffic for `day_key`.
    pub fn get_daily_traffic(&self, day_key: &str) -> Result<DailyTraffic, StorageError> {
        let row = self
            .conn
            .query_row(
                "SELECT upload_bytes, download_bytes FROM daily_traffic WHERE day_key = ?1",
                params![day_key],
                |r| {
                    let up: i64 = r.get(0)?;
                    let down: i64 = r.get(1)?;
                    Ok(DailyTraffic {
                        upload_bytes: up.max(0) as u64,
                        download_bytes: down.max(0) as u64,
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or_default())
    }

    /// Lists up to `limit` most recent daily traffic buckets ordered oldest-to-newest for charting.
    pub fn list_daily_traffic(
        &self,
        limit: u32,
    ) -> Result<Vec<(String, DailyTraffic)>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT day_key, upload_bytes, download_bytes FROM daily_traffic ORDER BY day_key DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![i64::from(limit)], |r| {
            let day: String = r.get(0)?;
            let up: i64 = r.get(1)?;
            let down: i64 = r.get(2)?;
            Ok((
                day,
                DailyTraffic {
                    upload_bytes: up.max(0) as u64,
                    download_bytes: down.max(0) as u64,
                },
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out.reverse();
        Ok(out)
    }

    /// Persists a custom `[Host]` domain -> IP mapping.
    pub fn set_host_mapping(&self, domain: &str, ip: &str) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO hosts (domain, ip)
            VALUES (?1, ?2)
            ON CONFLICT(domain) DO UPDATE SET ip = excluded.ip
            "#,
            params![domain, ip],
        )?;
        Ok(())
    }

    /// Deletes a custom `[Host]` mapping by domain.
    pub fn delete_host_mapping(&self, domain: &str) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM hosts WHERE domain = ?1", params![domain])?;
        Ok(n > 0)
    }

    /// Lists all custom `[Host]` mappings sorted by domain.
    pub fn list_host_mappings(&self) -> Result<Vec<(String, String)>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT domain, ip FROM hosts ORDER BY domain ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Inserts or updates a URL / Header rewrite rule.
    pub fn insert_rewrite_rule(&self, rule: &StoredRewriteRule) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO rewrite_rules (id, pattern, action, replacement, enabled)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(id) DO UPDATE SET
                pattern = excluded.pattern,
                action = excluded.action,
                replacement = excluded.replacement,
                enabled = excluded.enabled
            "#,
            params![
                rule.id,
                rule.pattern,
                rule.action,
                rule.replacement,
                if rule.enabled { 1i64 } else { 0i64 }
            ],
        )?;
        Ok(())
    }

    /// Lists all persisted rewrite rules.
    pub fn list_rewrite_rules(&self) -> Result<Vec<StoredRewriteRule>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, pattern, action, replacement, enabled FROM rewrite_rules ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let en: i64 = r.get(4)?;
            Ok(StoredRewriteRule {
                id: r.get(0)?,
                pattern: r.get(1)?,
                action: r.get(2)?,
                replacement: r.get(3)?,
                enabled: en != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Deletes a rewrite rule by ID.
    pub fn delete_rewrite_rule(&self, id: &str) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM rewrite_rules WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    /// Inserts or updates an HTTP rule (position included).
    pub fn upsert_http_rule(&self, rule: &StoredHttpRule) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO http_rules (id, position, enabled, spec_json, legacy_json, created_at_ms)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(id) DO UPDATE SET
                position = excluded.position,
                enabled = excluded.enabled,
                spec_json = excluded.spec_json,
                legacy_json = excluded.legacy_json
            "#,
            params![
                rule.id,
                rule.position,
                i64::from(rule.enabled),
                rule.spec_json,
                rule.legacy_json,
                rule.created_at_ms
            ],
        )?;
        Ok(())
    }

    /// HTTP rules in list order.
    pub fn list_http_rules(&self) -> Result<Vec<StoredHttpRule>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, position, enabled, spec_json, legacy_json, created_at_ms \
             FROM http_rules ORDER BY position ASC, created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let en: i64 = r.get(2)?;
            Ok(StoredHttpRule {
                id: r.get(0)?,
                position: r.get(1)?,
                enabled: en != 0,
                spec_json: r.get(3)?,
                legacy_json: r.get(4)?,
                created_at_ms: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Deletes an HTTP rule; `false` when there was none with that id.
    pub fn delete_http_rule(&self, id: &str) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM http_rules WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    /// Rewrites every position so the list follows `ids` (0, 1, 2, …), in
    /// one transaction. Ids not in the table are ignored.
    pub fn reorder_http_rules(&mut self, ids: &[String]) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        for (i, id) in ids.iter().enumerate() {
            tx.execute(
                "UPDATE http_rules SET position = ?1 WHERE id = ?2",
                params![i as i64, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Moves every M4.5 rewrite rule into `http_rules` in one transaction:
    /// `convert` turns a rule into `(spec_json, legacy_json)`; rules it
    /// returns `None` for stay in `rewrite_rules`. Ids already present in
    /// `http_rules` are dropped from `rewrite_rules` without a copy. Returns
    /// how many rules were moved.
    pub fn migrate_rewrite_rules(
        &mut self,
        convert: &dyn Fn(&StoredRewriteRule) -> Option<(String, String)>,
        now_ms: i64,
    ) -> Result<usize, StorageError> {
        let legacy = self.list_rewrite_rules()?;
        if legacy.is_empty() {
            return Ok(0);
        }
        let existing: std::collections::HashSet<String> =
            self.list_http_rules()?.into_iter().map(|r| r.id).collect();
        let mut next: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(position) + 1, 0) FROM http_rules",
            [],
            |r| r.get(0),
        )?;
        let tx = self.conn.transaction()?;
        let mut moved = 0usize;
        for r in &legacy {
            if existing.contains(&r.id) {
                tx.execute("DELETE FROM rewrite_rules WHERE id = ?1", params![r.id])?;
                continue;
            }
            let Some((spec, legacy_json)) = convert(r) else {
                continue;
            };
            tx.execute(
                "INSERT INTO http_rules (id, position, enabled, spec_json, legacy_json, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![r.id, next, i64::from(r.enabled), spec, legacy_json, now_ms],
            )?;
            tx.execute("DELETE FROM rewrite_rules WHERE id = ?1", params![r.id])?;
            next += 1;
            moved += 1;
        }
        tx.commit()?;
        Ok(moved)
    }

    /// Inserts or updates a configuration module.
    pub fn save_module(&self, module: &StoredModule) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO modules (
                id, name, description, source_url, raw_content, enabled, updated_at_ms,
                format, position, arguments_json, dep_hashes_json, update_interval_s, last_update_status
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                source_url = excluded.source_url,
                raw_content = excluded.raw_content,
                enabled = excluded.enabled,
                updated_at_ms = excluded.updated_at_ms,
                format = excluded.format,
                position = excluded.position,
                arguments_json = excluded.arguments_json,
                dep_hashes_json = excluded.dep_hashes_json,
                update_interval_s = excluded.update_interval_s,
                last_update_status = excluded.last_update_status
            "#,
            params![
                module.id,
                module.name,
                module.description,
                module.source_url,
                module.raw_content,
                if module.enabled { 1i64 } else { 0i64 },
                module.updated_at_ms,
                module.format,
                module.position,
                module.arguments_json,
                module.dep_hashes_json,
                module.update_interval_s,
                module.last_update_status,
            ],
        )?;
        Ok(())
    }

    fn row_to_module(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredModule> {
        let en: i64 = r.get(5)?;
        Ok(StoredModule {
            id: r.get(0)?,
            name: r.get(1)?,
            description: r.get(2)?,
            source_url: r.get(3)?,
            raw_content: r.get(4)?,
            enabled: en != 0,
            updated_at_ms: r.get(6)?,
            format: r.get(7)?,
            position: r.get(8)?,
            arguments_json: r.get(9)?,
            dep_hashes_json: r.get(10)?,
            update_interval_s: r.get(11)?,
            last_update_status: r.get(12)?,
        })
    }

    /// Loads one module by ID.
    pub fn get_module(&self, id: &str) -> Result<Option<StoredModule>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, description, source_url, raw_content, enabled, updated_at_ms, \
             format, position, arguments_json, dep_hashes_json, update_interval_s, last_update_status \
             FROM modules WHERE id = ?1",
        )?;
        Ok(stmt
            .query_row(params![id], Self::row_to_module)
            .optional()?)
    }

    /// Lists all saved modules in merge order (`position ASC, updated_at_ms ASC, id ASC`).
    pub fn list_modules(&self) -> Result<Vec<StoredModule>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, description, source_url, raw_content, enabled, updated_at_ms, \
             format, position, arguments_json, dep_hashes_json, update_interval_s, last_update_status \
             FROM modules ORDER BY position ASC, updated_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], Self::row_to_module)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Persists user argument overrides (`JSON` object) for one module.
    pub fn update_module_arguments(
        &self,
        id: &str,
        arguments_json: &str,
    ) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            "UPDATE modules SET arguments_json = ?2 WHERE id = ?1",
            params![id, arguments_json],
        )?;
        Ok(n > 0)
    }

    /// Reorders modules according to `ordered_ids` (0, 1, 2, ...).
    pub fn reorder_modules(&self, ordered_ids: &[String]) -> Result<(), StorageError> {
        let tx = self.conn.unchecked_transaction()?;
        for (idx, id) in ordered_ids.iter().enumerate() {
            tx.execute(
                "UPDATE modules SET position = ?2 WHERE id = ?1",
                params![id, idx as i64],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Toggles a module's enabled state.
    pub fn set_module_enabled(&self, id: &str, enabled: bool) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            "UPDATE modules SET enabled = ?2 WHERE id = ?1",
            params![id, if enabled { 1i64 } else { 0i64 }],
        )?;
        Ok(n > 0)
    }

    /// Deletes a module by ID.
    pub fn delete_module(&self, id: &str) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM modules WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    /// Inserts or replaces a downloaded script body.
    pub fn save_script_file(&self, file: &StoredScriptFile) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO script_files (url, sha256, body, fetched_at_ms, checked_at_ms, last_error)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(url) DO UPDATE SET
                sha256 = excluded.sha256,
                body = excluded.body,
                fetched_at_ms = excluded.fetched_at_ms,
                checked_at_ms = excluded.checked_at_ms,
                last_error = excluded.last_error
            "#,
            params![
                file.url,
                file.sha256,
                file.body,
                file.fetched_at_ms,
                file.checked_at_ms,
                file.last_error,
            ],
        )?;
        Ok(())
    }

    /// Records a failed download try; the kept body (if any) stays. Returns
    /// false when no body is stored for `url`.
    pub fn mark_script_file_failed(
        &self,
        url: &str,
        checked_at_ms: i64,
        error: &str,
    ) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            "UPDATE script_files SET checked_at_ms = ?2, last_error = ?3 WHERE url = ?1",
            params![url, checked_at_ms, error],
        )?;
        Ok(n > 0)
    }

    /// Loads one script body by URL.
    pub fn load_script_file(&self, url: &str) -> Result<Option<StoredScriptFile>, StorageError> {
        self.conn
            .query_row(
                "SELECT url, sha256, body, fetched_at_ms, checked_at_ms, last_error FROM script_files WHERE url = ?1",
                params![url],
                Self::row_to_script_file,
            )
            .optional()
            .map_err(StorageError::from)
    }

    /// Lists all stored script bodies ordered by URL.
    pub fn list_script_files(&self) -> Result<Vec<StoredScriptFile>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT url, sha256, body, fetched_at_ms, checked_at_ms, last_error FROM script_files ORDER BY url ASC",
        )?;
        let rows = stmt.query_map([], Self::row_to_script_file)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Deletes a stored script body by URL.
    pub fn delete_script_file(&self, url: &str) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM script_files WHERE url = ?1", params![url])?;
        Ok(n > 0)
    }

    fn row_to_script_file(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredScriptFile> {
        Ok(StoredScriptFile {
            url: row.get(0)?,
            sha256: row.get(1)?,
            body: row.get(2)?,
            fetched_at_ms: row.get(3)?,
            checked_at_ms: row.get(4)?,
            last_error: row.get(5)?,
        })
    }

    // -----------------------------------------------------------------------
    // Fuse peers (M4.16 T3, ADR-0027)
    // -----------------------------------------------------------------------

    /// Inserts or replaces an authorized Fuse peer (public key & metadata only).
    pub fn upsert_fuse_peer(&self, peer: &StoredFusePeer) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO fuse_peers (
                device_id, display_name, public_key_b64, role, virtual_ip,
                allow_lan_access, allow_exit_node, lan_cidrs_json, relay_group,
                static_endpoints_json, lan_endpoints_json, wan_endpoints_json,
                source, updated_at_ms
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
            ON CONFLICT(device_id) DO UPDATE SET
                display_name = excluded.display_name,
                public_key_b64 = excluded.public_key_b64,
                role = excluded.role,
                virtual_ip = excluded.virtual_ip,
                allow_lan_access = excluded.allow_lan_access,
                allow_exit_node = excluded.allow_exit_node,
                lan_cidrs_json = excluded.lan_cidrs_json,
                relay_group = excluded.relay_group,
                static_endpoints_json = excluded.static_endpoints_json,
                lan_endpoints_json = excluded.lan_endpoints_json,
                wan_endpoints_json = excluded.wan_endpoints_json,
                source = excluded.source,
                updated_at_ms = excluded.updated_at_ms
            "#,
            params![
                peer.device_id,
                peer.display_name,
                peer.public_key_b64,
                peer.role,
                peer.virtual_ip,
                if peer.allow_lan_access { 1i64 } else { 0i64 },
                if peer.allow_exit_node { 1i64 } else { 0i64 },
                peer.lan_cidrs_json,
                peer.relay_group,
                peer.static_endpoints_json,
                peer.lan_endpoints_json,
                peer.wan_endpoints_json,
                peer.source,
                peer.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    /// Loads one Fuse peer by `device_id`.
    pub fn get_fuse_peer(&self, device_id: &str) -> Result<Option<StoredFusePeer>, StorageError> {
        self.conn
            .query_row(
                r#"
                SELECT
                    device_id, display_name, public_key_b64, role, virtual_ip,
                    allow_lan_access, allow_exit_node, lan_cidrs_json, relay_group,
                    static_endpoints_json, lan_endpoints_json, wan_endpoints_json,
                    source, updated_at_ms
                FROM fuse_peers
                WHERE device_id = ?1
                "#,
                params![device_id],
                Self::row_to_fuse_peer,
            )
            .optional()
            .map_err(StorageError::from)
    }

    /// Lists all stored Fuse peers ordered by `display_name`, then `device_id`.
    pub fn list_fuse_peers(&self) -> Result<Vec<StoredFusePeer>, StorageError> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT
                device_id, display_name, public_key_b64, role, virtual_ip,
                allow_lan_access, allow_exit_node, lan_cidrs_json, relay_group,
                static_endpoints_json, lan_endpoints_json, wan_endpoints_json,
                source, updated_at_ms
            FROM fuse_peers
            ORDER BY display_name ASC, device_id ASC
            "#,
        )?;
        let rows = stmt.query_map([], Self::row_to_fuse_peer)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Deletes a Fuse peer by `device_id`. Returns `true` if a row was removed.
    pub fn delete_fuse_peer(&self, device_id: &str) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            "DELETE FROM fuse_peers WHERE device_id = ?1",
            params![device_id],
        )?;
        Ok(n > 0)
    }

    /// Updates live LAN/WAN endpoints for an existing Fuse peer.
    pub fn update_fuse_peer_endpoints(
        &self,
        device_id: &str,
        lan_endpoints_json: &str,
        wan_endpoints_json: &str,
        updated_at_ms: i64,
    ) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            r#"
            UPDATE fuse_peers
            SET lan_endpoints_json = ?2, wan_endpoints_json = ?3, updated_at_ms = ?4
            WHERE device_id = ?1
            "#,
            params![
                device_id,
                lan_endpoints_json,
                wan_endpoints_json,
                updated_at_ms
            ],
        )?;
        Ok(n > 0)
    }

    /// Updates the optional per-peer L3 proxy relay group (`None` disables override).
    pub fn set_fuse_peer_relay_group(
        &self,
        device_id: &str,
        relay_group: Option<&str>,
    ) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            "UPDATE fuse_peers SET relay_group = ?2 WHERE device_id = ?1",
            params![device_id, relay_group],
        )?;
        Ok(n > 0)
    }

    fn row_to_fuse_peer(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredFusePeer> {
        let allow_lan: i64 = row.get(5)?;
        let allow_exit: i64 = row.get(6)?;
        Ok(StoredFusePeer {
            device_id: row.get(0)?,
            display_name: row.get(1)?,
            public_key_b64: row.get(2)?,
            role: row.get(3)?,
            virtual_ip: row.get(4)?,
            allow_lan_access: allow_lan != 0,
            allow_exit_node: allow_exit != 0,
            lan_cidrs_json: row.get(7)?,
            relay_group: row.get(8)?,
            static_endpoints_json: row.get(9)?,
            lan_endpoints_json: row.get(10)?,
            wan_endpoints_json: row.get(11)?,
            source: row.get(12)?,
            updated_at_ms: row.get(13)?,
        })
    }
}
