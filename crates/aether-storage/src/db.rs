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
}

/// Persisted subscription snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSubscription {
    pub profile_id: String,
    pub source_url: Option<String>,
    pub updated_at_ms: i64,
    pub ir_json: String,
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

/// Control-plane SQLite store.
pub struct Storage {
    conn: Connection,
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
            "#,
        )?;
        Ok(())
    }

    /// Inserts or updates a subscription IR snapshot without touching `user_override_rules`.
    pub fn save_subscription(
        &self,
        profile_id: &str,
        source_url: Option<&str>,
        updated_at_ms: i64,
        ir_json: &str,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            r#"
            INSERT INTO subscriptions (profile_id, source_url, updated_at_ms, ir_json)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(profile_id) DO UPDATE SET
                source_url = excluded.source_url,
                updated_at_ms = excluded.updated_at_ms,
                ir_json = excluded.ir_json
            "#,
            params![profile_id, source_url, updated_at_ms, ir_json],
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
                "SELECT profile_id, source_url, updated_at_ms, ir_json FROM subscriptions WHERE profile_id = ?1",
                params![profile_id],
                |row| {
                    Ok(StoredSubscription {
                        profile_id: row.get(0)?,
                        source_url: row.get(1)?,
                        updated_at_ms: row.get(2)?,
                        ir_json: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::from)
    }

    /// Loads the most recently updated subscription, if any.
    pub fn load_latest_subscription(&self) -> Result<Option<StoredSubscription>, StorageError> {
        self.conn
            .query_row(
                "SELECT profile_id, source_url, updated_at_ms, ir_json FROM subscriptions ORDER BY updated_at_ms DESC LIMIT 1",
                [],
                |row| {
                    Ok(StoredSubscription {
                        profile_id: row.get(0)?,
                        source_url: row.get(1)?,
                        updated_at_ms: row.get(2)?,
                        ir_json: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::from)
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
}
