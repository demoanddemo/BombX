//! Config snapshots, version history, protected services and held updates
//! (M4.13, ADR-0018). Only adds tables; existing tables are unchanged.
//!
//! A [`ConfigSnapshot`] holds every *input* the control plane compiles from:
//! subscriptions and config files (raw text), user rules, selections,
//! detours, hosts, rewrite rules, HTTP rules (v2), modules, and the
//! routing-relevant settings
//! chosen by the caller's key filter. App preferences, AI credentials and
//! GEO database bookkeeping are left to the caller to exclude.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::db::{
    Storage, StorageError, StoredHttpRule, StoredModule, StoredRewriteRule, StoredSubscription,
    UserOverrideRule,
};

/// Bump when [`ConfigSnapshot`] gains or changes fields.
/// 2 (M4.15): `http_rules`; a version-1 snapshot reads with none.
pub const CONFIG_SNAPSHOT_VERSION: u32 = 2;

/// Every compile input, as stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSnapshot {
    pub version: u32,
    pub subscriptions: Vec<StoredSubscription>,
    pub user_rules: Vec<UserOverrideRule>,
    pub selections: Vec<(String, String)>,
    pub detours: Vec<(String, String)>,
    pub settings: Vec<(String, String)>,
    pub hosts: Vec<(String, String)>,
    pub rewrite_rules: Vec<StoredRewriteRule>,
    pub modules: Vec<StoredModule>,
    #[serde(default)]
    pub http_rules: Vec<StoredHttpRule>,
}

/// One row of `config_versions` without its payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigVersionRow {
    pub id: i64,
    pub created_at_ms: i64,
    pub reason: String,
    pub summary: String,
    pub payload_bytes: u64,
}

pub(crate) fn init_schema(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS config_versions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at_ms INTEGER NOT NULL,
            reason TEXT NOT NULL,
            summary TEXT NOT NULL,
            payload TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS protected_services (
            id TEXT PRIMARY KEY,
            updated_at_ms INTEGER NOT NULL,
            json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS pending_updates (
            id TEXT PRIMARY KEY,
            created_at_ms INTEGER NOT NULL,
            source_key TEXT NOT NULL,
            json TEXT NOT NULL
        );
        "#,
    )?;
    Ok(())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl Storage {
    /// Captures every compile input. `keep_setting` decides which `settings`
    /// keys are configuration (and so belong in the snapshot).
    pub fn capture_config_snapshot(
        &self,
        keep_setting: &dyn Fn(&str) -> bool,
    ) -> Result<ConfigSnapshot, StorageError> {
        let mut subscriptions = self.list_subscriptions()?;
        subscriptions.sort_by(|a, b| a.profile_id.cmp(&b.profile_id));
        let mut user_rules = self.list_user_override_rules()?;
        user_rules.sort_by(|a, b| (a.created_at_ms, &a.id).cmp(&(b.created_at_ms, &b.id)));
        let mut selections: Vec<(String, String)> = self.list_selections()?.into_iter().collect();
        selections.sort();
        let mut detours: Vec<(String, String)> = self.list_detours()?.into_iter().collect();
        detours.sort();
        let mut hosts = self.list_host_mappings()?;
        hosts.sort();
        let mut rewrite_rules = self.list_rewrite_rules()?;
        rewrite_rules.sort_by(|a, b| a.id.cmp(&b.id));
        let mut modules = self.list_modules()?;
        modules.sort_by(|a, b| a.id.cmp(&b.id));
        let http_rules = self.list_http_rules()?;

        let mut stmt = self
            .conn
            .prepare("SELECT key, value FROM settings ORDER BY key")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut settings = Vec::new();
        for r in rows {
            let (k, v) = r?;
            if keep_setting(&k) {
                settings.push((k, v));
            }
        }

        Ok(ConfigSnapshot {
            version: CONFIG_SNAPSHOT_VERSION,
            subscriptions,
            user_rules,
            selections,
            detours,
            settings,
            hosts,
            rewrite_rules,
            modules,
            http_rules,
        })
    }

    /// Replaces every compile input with `snap` in one transaction. Settings
    /// keys that `keep_setting` accepts are replaced; all other settings
    /// (preferences, credentials) stay as they are.
    pub fn restore_config_snapshot(
        &mut self,
        snap: &ConfigSnapshot,
        keep_setting: &dyn Fn(&str) -> bool,
    ) -> Result<(), StorageError> {
        if snap.version > CONFIG_SNAPSHOT_VERSION {
            return Err(StorageError::Corrupt(format!(
                "config snapshot version {} is newer than {CONFIG_SNAPSHOT_VERSION}",
                snap.version
            )));
        }
        let old_keys: Vec<String> = {
            let mut stmt = self.conn.prepare("SELECT key FROM settings")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            let mut keys = Vec::new();
            for r in rows {
                let k = r?;
                if keep_setting(&k) {
                    keys.push(k);
                }
            }
            keys
        };

        let tx = self.conn.transaction()?;
        tx.execute_batch(
            "DELETE FROM subscriptions; DELETE FROM user_override_rules; \
             DELETE FROM selections; DELETE FROM detours; DELETE FROM hosts; \
             DELETE FROM rewrite_rules; DELETE FROM modules; DELETE FROM http_rules;",
        )?;
        for k in &old_keys {
            tx.execute("DELETE FROM settings WHERE key = ?1", params![k])?;
        }
        for sub in &snap.subscriptions {
            tx.execute(
                r#"INSERT INTO subscriptions (
                    profile_id, name, source_url, user_agent, updated_at_ms,
                    ir_json, raw_content, upload_bytes, download_bytes, total_bytes, expire_unix
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"#,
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
        }
        for r in &snap.user_rules {
            tx.execute(
                "INSERT INTO user_override_rules (id, created_at_ms, match_kind, pattern, action_json) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![r.id, r.created_at_ms, r.match_kind, r.pattern, r.action_json],
            )?;
        }
        let now = now_ms();
        for (g, n) in &snap.selections {
            tx.execute(
                "INSERT INTO selections (group_id, node_id, updated_at_ms) VALUES (?1, ?2, ?3)",
                params![g, n, now],
            )?;
        }
        for (n, d) in &snap.detours {
            tx.execute(
                "INSERT INTO detours (node_id, detour_node_id) VALUES (?1, ?2)",
                params![n, d],
            )?;
        }
        for (k, v) in &snap.settings {
            tx.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )?;
        }
        for (d, ip) in &snap.hosts {
            tx.execute(
                "INSERT INTO hosts (domain, ip) VALUES (?1, ?2)",
                params![d, ip],
            )?;
        }
        for r in &snap.rewrite_rules {
            tx.execute(
                "INSERT INTO rewrite_rules (id, pattern, action, replacement, enabled) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    r.id,
                    r.pattern,
                    r.action,
                    r.replacement,
                    i64::from(r.enabled)
                ],
            )?;
        }
        for m in &snap.modules {
            tx.execute(
                "INSERT INTO modules (id, name, description, source_url, raw_content, enabled, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    m.id,
                    m.name,
                    m.description,
                    m.source_url,
                    m.raw_content,
                    i64::from(m.enabled),
                    m.updated_at_ms
                ],
            )?;
        }
        for r in &snap.http_rules {
            tx.execute(
                "INSERT INTO http_rules (id, position, enabled, spec_json, legacy_json, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    r.id,
                    r.position,
                    i64::from(r.enabled),
                    r.spec_json,
                    r.legacy_json,
                    r.created_at_ms
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Appends a version and returns its id.
    pub fn insert_config_version(
        &self,
        created_at_ms: i64,
        reason: &str,
        summary: &str,
        payload: &str,
    ) -> Result<i64, StorageError> {
        self.conn.execute(
            "INSERT INTO config_versions (created_at_ms, reason, summary, payload) VALUES (?1, ?2, ?3, ?4)",
            params![created_at_ms, reason, summary, payload],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Replaces a version's payload and summary in place (merging quick
    /// successive edits into one version).
    pub fn update_config_version(
        &self,
        id: i64,
        created_at_ms: i64,
        summary: &str,
        payload: &str,
    ) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            "UPDATE config_versions SET created_at_ms = ?2, summary = ?3, payload = ?4 WHERE id = ?1",
            params![id, created_at_ms, summary, payload],
        )?;
        Ok(n > 0)
    }

    /// Versions, newest first, without payloads.
    pub fn list_config_versions(&self) -> Result<Vec<ConfigVersionRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, created_at_ms, reason, summary, length(CAST(payload AS BLOB)) \
             FROM config_versions ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ConfigVersionRow {
                id: row.get(0)?,
                created_at_ms: row.get(1)?,
                reason: row.get(2)?,
                summary: row.get(3)?,
                payload_bytes: row.get::<_, i64>(4)?.max(0) as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// The payload of one version.
    pub fn load_config_version(&self, id: i64) -> Result<Option<String>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT payload FROM config_versions WHERE id = ?1",
                params![id],
                |row| row.get::<_, String>(0),
            )
            .optional()?)
    }

    pub fn delete_config_version(&self, id: i64) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM config_versions WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    /// Protected services as `(id, json)`, oldest first.
    pub fn list_protected_services(&self) -> Result<Vec<(String, String)>, StorageError> {
        self.list_json("SELECT id, json FROM protected_services ORDER BY updated_at_ms, id")
    }

    pub fn save_protected_service(&self, id: &str, json: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO protected_services (id, updated_at_ms, json) VALUES (?1, ?2, ?3) \
             ON CONFLICT(id) DO UPDATE SET json = excluded.json",
            params![id, now_ms(), json],
        )?;
        Ok(())
    }

    pub fn delete_protected_service(&self, id: &str) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM protected_services WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    /// Held updates as `(id, json)`, newest first.
    pub fn list_pending_updates(&self) -> Result<Vec<(String, String)>, StorageError> {
        self.list_json("SELECT id, json FROM pending_updates ORDER BY created_at_ms DESC, id")
    }

    /// Stores a held update; an older one from the same source is replaced.
    pub fn save_pending_update(
        &self,
        id: &str,
        source_key: &str,
        json: &str,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "DELETE FROM pending_updates WHERE source_key = ?1",
            params![source_key],
        )?;
        self.conn.execute(
            "INSERT INTO pending_updates (id, created_at_ms, source_key, json) VALUES (?1, ?2, ?3, ?4)",
            params![id, now_ms(), source_key, json],
        )?;
        Ok(())
    }

    pub fn delete_pending_update(&self, id: &str) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM pending_updates WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    fn list_json(&self, sql: &str) -> Result<Vec<(String, String)>, StorageError> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn keep(k: &str) -> bool {
        k == "routing_mode" || k.starts_with("sub_opts:")
    }

    #[test]
    fn snapshot_round_trip_restores_inputs_and_keeps_preferences() {
        let mut store = Storage::open_in_memory().unwrap();
        store
            .save_subscription("profile-1", Some("https://example.com/a"), 1, "{}")
            .unwrap();
        store.set_selection("Proxy", "n1", 1).unwrap();
        store.set_setting("routing_mode", "Rule").unwrap();
        store.set_setting("ai_api_key", "fixture-key").unwrap();
        store.set_host_mapping("nas.example", "192.0.2.5").unwrap();
        let snap = store.capture_config_snapshot(&keep).unwrap();
        assert_eq!(snap.settings, vec![("routing_mode".into(), "Rule".into())]);

        store.delete_subscription("profile-1").unwrap();
        store.set_selection("Proxy", "n2", 2).unwrap();
        store.set_setting("routing_mode", "Global").unwrap();
        store.set_setting("sub_opts:profile-9", "x").unwrap();
        store.set_setting("ai_api_key", "fixture-new").unwrap();

        store.restore_config_snapshot(&snap, &keep).unwrap();
        let again = store.capture_config_snapshot(&keep).unwrap();
        assert_eq!(again, snap);
        assert_eq!(
            store.get_setting("ai_api_key").unwrap().as_deref(),
            Some("fixture-new"),
            "preferences and credentials are not part of a snapshot"
        );
        assert_eq!(store.get_setting("sub_opts:profile-9").unwrap(), None);
    }

    #[test]
    fn versions_protected_services_and_pending_updates() {
        let store = Storage::open_in_memory().unwrap();
        let a = store
            .insert_config_version(1, "subscription", "a", "{}")
            .unwrap();
        let b = store
            .insert_config_version(2, "rules", "b", "{\"x\":1}")
            .unwrap();
        assert!(
            store
                .update_config_version(b, 3, "b2", "{\"x\":2}")
                .unwrap()
        );
        let rows = store.list_config_versions().unwrap();
        assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), vec![b, a]);
        assert_eq!(rows[0].summary, "b2");
        assert_eq!(rows[0].payload_bytes, 7);
        assert_eq!(
            store.load_config_version(b).unwrap().as_deref(),
            Some("{\"x\":2}")
        );
        assert!(store.delete_config_version(a).unwrap());

        store.save_protected_service("s1", "{}").unwrap();
        store.save_protected_service("s1", "{\"n\":1}").unwrap();
        assert_eq!(
            store.list_protected_services().unwrap(),
            vec![("s1".into(), "{\"n\":1}".into())]
        );
        assert!(store.delete_protected_service("s1").unwrap());

        store
            .save_pending_update("p1", "sub:profile-1", "{}")
            .unwrap();
        store
            .save_pending_update("p2", "sub:profile-1", "{}")
            .unwrap();
        store
            .save_pending_update("p3", "config:profile-2", "{}")
            .unwrap();
        let ids: Vec<String> = store
            .list_pending_updates()
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(ids.len(), 2, "one held update per source");
        assert!(ids.contains(&"p2".to_string()) && ids.contains(&"p3".to_string()));
    }
}
