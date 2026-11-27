use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::vault::models::{
    BackupCode, EncryptedAttachment, SubVault, Tombstone, VaultDocument, VaultItem, VaultSettings,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MergeSummary {
    pub added_from_remote: usize,
    pub updated_from_remote: usize,
    pub deleted_from_remote: usize,
    pub pushed_to_remote: usize,
    pub conflicts_preserved: usize,
}

impl MergeSummary {
    pub fn has_changes(&self) -> bool {
        self.added_from_remote > 0
            || self.updated_from_remote > 0
            || self.deleted_from_remote > 0
            || self.pushed_to_remote > 0
            || self.conflicts_preserved > 0
    }

    pub fn accumulate(&mut self, other: &MergeSummary) {
        self.added_from_remote += other.added_from_remote;
        self.updated_from_remote += other.updated_from_remote;
        self.deleted_from_remote += other.deleted_from_remote;
        self.pushed_to_remote += other.pushed_to_remote;
        self.conflicts_preserved += other.conflicts_preserved;
    }
}

#[derive(Debug, Clone)]
pub struct MergeResult {
    pub document: VaultDocument,
    pub summary: MergeSummary,
    pub local_changed: bool,
    pub remote_changed: bool,
}

/// Compares two RFC3339 timestamps chronologically, falling back to string order if unparseable.
pub fn compare_timestamps(a: &str, b: &str) -> Ordering {
    match (
        DateTime::parse_from_rfc3339(a),
        DateTime::parse_from_rfc3339(b),
    ) {
        (Ok(da), Ok(db)) => da.with_timezone(&Utc).cmp(&db.with_timezone(&Utc)),
        _ => a.cmp(b),
    }
}

fn max_timestamp(a: &str, b: &str) -> String {
    if compare_timestamps(a, b) == Ordering::Less {
        b.to_string()
    } else {
        a.to_string()
    }
}

fn min_timestamp(a: &str, b: &str) -> String {
    if compare_timestamps(a, b) == Ordering::Greater {
        b.to_string()
    } else {
        a.to_string()
    }
}

fn merge_tombstones(local: &[Tombstone], remote: &[Tombstone]) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for t in local.iter().chain(remote.iter()) {
        map.entry(t.id.clone())
            .and_modify(|existing| {
                if compare_timestamps(&t.deleted_at, existing) == Ordering::Greater {
                    *existing = t.deleted_at.clone();
                }
            })
            .or_insert_with(|| t.deleted_at.clone());
    }
    map
}

/// Checks whether two versions of the same item have genuinely diverged in core secret/payload content
/// (ignoring purely monotonic backup-code `used` flags and `updated_at` timestamps).
fn item_core_diverged(a: &VaultItem, b: &VaultItem) -> bool {
    if a.title != b.title
        || a.vault_id != b.vault_id
        || a.item_type != b.item_type
        || a.notes != b.notes
        || a.data != b.data
        || a.tags != b.tags
    {
        return true;
    }

    // Check if the set of backup code values themselves diverged (not just `used` flags)
    let codes_a: HashSet<&str> = a.backup_codes.iter().map(|c| c.code.trim()).collect();
    let codes_b: HashSet<&str> = b.backup_codes.iter().map(|c| c.code.trim()).collect();
    if codes_a != codes_b {
        // Only treat as core divergence if one side has codes the other doesn't AND
        // both sides actually had codes modified; wait: we can union backup codes cleanly
        // so adding backup codes on one device doesn't need a conflict copy!
        return false;
    }

    false
}

/// Monotonically merges backup codes per code value:
/// if a code is marked `used` on either device, keep it `used` with the earliest `used_at`.
fn merge_backup_codes(
    primary: &[BackupCode],
    secondary: &[BackupCode],
    concurrent: bool,
) -> (Vec<BackupCode>, bool) {
    let mut secondary_by_code: HashMap<String, &BackupCode> = HashMap::new();
    for c in secondary {
        secondary_by_code.insert(c.code.trim().to_string(), c);
    }

    let mut result = Vec::with_capacity(primary.len());
    let mut seen: HashSet<String> = HashSet::new();
    let mut changed_vs_primary = false;

    for p in primary {
        let key = p.code.trim().to_string();
        seen.insert(key.clone());
        let mut merged = p.clone();
        if let Some(s) = secondary_by_code.get(&key) {
            if s.used && !merged.used {
                merged.used = true;
                merged.used_at = s.used_at.clone();
                changed_vs_primary = true;
            } else if s.used && merged.used {
                let earliest = match (&merged.used_at, &s.used_at) {
                    (Some(a), Some(b)) => Some(min_timestamp(a, b)),
                    (Some(a), None) => Some(a.clone()),
                    (None, Some(b)) => Some(b.clone()),
                    (None, None) => None,
                };
                if earliest != merged.used_at {
                    merged.used_at = earliest;
                    changed_vs_primary = true;
                }
            }
        }
        result.push(merged);
    }

    // If modified concurrently, preserve any newly imported codes from the secondary side as well
    if concurrent {
        for s in secondary {
            let key = s.code.trim().to_string();
            if !seen.contains(&key) {
                seen.insert(key);
                result.push(s.clone());
                changed_vs_primary = true;
            }
        }
    }

    (result, changed_vs_primary)
}

/// Merges attachments by `attachment.id`. When edits happened concurrently, keeps
/// attachments added on either side so newly attached files are never dropped.
fn merge_attachments(
    primary: &[EncryptedAttachment],
    secondary: &[EncryptedAttachment],
    concurrent: bool,
) -> (Vec<EncryptedAttachment>, bool) {
    let mut result = primary.to_vec();
    let mut changed_vs_primary = false;

    if concurrent {
        let mut existing_ids: HashSet<String> = result.iter().map(|a| a.id.clone()).collect();
        for att in secondary {
            if existing_ids.insert(att.id.clone()) {
                result.push(att.clone());
                changed_vs_primary = true;
            }
        }
    }

    (result, changed_vs_primary)
}

fn items_content_equal(a: &VaultItem, b: &VaultItem) -> bool {
    a.vault_id == b.vault_id
        && a.item_type == b.item_type
        && a.title == b.title
        && a.favorite == b.favorite
        && a.tags == b.tags
        && a.notes == b.notes
        && a.backup_codes == b.backup_codes
        && a.attachments == b.attachments
        && a.data == b.data
}

fn conflict_copy_title(original: &str) -> String {
    if original.ends_with("(Sync Conflict)") {
        original.to_string()
    } else {
        format!("{original} (Sync Conflict)")
    }
}

/// Deterministic conflict-safe item-level merge between local and remote `VaultDocument`s.
pub fn merge_vault_documents(local: &VaultDocument, remote: &VaultDocument) -> MergeResult {
    let mut summary = MergeSummary::default();
    let mut local_changed = false;
    let mut remote_changed = false;

    // Earliest known common sync point across both documents.
    let common_sync_ts: Option<String> = match (&local.last_synced_at, &remote.last_synced_at) {
        (Some(l), Some(r)) => Some(min_timestamp(l, r)),
        (Some(l), None) => Some(l.clone()),
        (None, Some(r)) => Some(r.clone()),
        (None, None) => None,
    };

    // -------------------------------------------------------------------------
    // 1. Merge Sub-Vaults + Vault Tombstones
    // -------------------------------------------------------------------------
    let mut vault_tombstones = merge_tombstones(&local.deleted_vaults, &remote.deleted_vaults);
    let local_vaults: HashMap<&str, &SubVault> =
        local.vaults.iter().map(|v| (v.id.as_str(), v)).collect();
    let remote_vaults: HashMap<&str, &SubVault> =
        remote.vaults.iter().map(|v| (v.id.as_str(), v)).collect();

    let mut all_vault_ids: Vec<String> = Vec::new();
    let mut seen_vault_ids: HashSet<String> = HashSet::new();
    for v in local.vaults.iter().chain(remote.vaults.iter()) {
        if seen_vault_ids.insert(v.id.clone()) {
            all_vault_ids.push(v.id.clone());
        }
    }

    let mut merged_vaults: Vec<SubVault> = Vec::new();
    let mut deleted_vault_candidates: Vec<SubVault> = Vec::new();

    for vid in &all_vault_ids {
        let lv = local_vaults.get(vid.as_str()).copied();
        let rv = remote_vaults.get(vid.as_str()).copied();

        let winning_vault: SubVault = match (lv, rv) {
            (Some(l), Some(r)) => {
                match compare_timestamps(&l.updated_at, &r.updated_at) {
                    Ordering::Less => {
                        local_changed = true;
                        r.clone()
                    }
                    Ordering::Greater => {
                        remote_changed = true;
                        l.clone()
                    }
                    Ordering::Equal => {
                        if l != r {
                            // Deterministic tie-breaker on name/id
                            if r.name < l.name {
                                local_changed = true;
                                r.clone()
                            } else {
                                remote_changed = true;
                                l.clone()
                            }
                        } else {
                            l.clone()
                        }
                    }
                }
            }
            (Some(l), None) => {
                if vault_tombstones.get(vid).is_some_and(|del_ts| {
                    compare_timestamps(del_ts, &l.updated_at) != Ordering::Less
                }) {
                    local_changed = true;
                    deleted_vault_candidates.push(l.clone());
                    continue;
                }
                remote_changed = true;
                l.clone()
            }
            (None, Some(r)) => {
                if vault_tombstones.get(vid).is_some_and(|del_ts| {
                    compare_timestamps(del_ts, &r.updated_at) != Ordering::Less
                }) {
                    remote_changed = true;
                    deleted_vault_candidates.push(r.clone());
                    continue;
                }
                local_changed = true;
                r.clone()
            }
            (None, None) => continue,
        };

        // Check tombstone against winning vault (for both-present case too)
        if let Some(del_ts) = vault_tombstones.get(vid) {
            if compare_timestamps(del_ts, &winning_vault.updated_at) != Ordering::Less {
                if lv.is_some() {
                    local_changed = true;
                }
                if rv.is_some() {
                    remote_changed = true;
                }
                deleted_vault_candidates.push(winning_vault);
                continue;
            } else {
                // Newer edit revives the vault; remove stale tombstone
                vault_tombstones.remove(vid);
            }
        }

        merged_vaults.push(winning_vault);
    }

    // Guarantee at least one vault always survives
    if merged_vaults.is_empty() {
        if let Some(revived) = deleted_vault_candidates
            .into_iter()
            .max_by(|a, b| compare_timestamps(&a.updated_at, &b.updated_at))
        {
            vault_tombstones.remove(&revived.id);
            merged_vaults.push(revived);
            local_changed = true;
            remote_changed = true;
        } else {
            let now = max_timestamp(&local.updated_at, &remote.updated_at);
            merged_vaults.push(SubVault {
                id: Uuid::new_v4().to_string(),
                name: "Personal".to_string(),
                icon: "user".to_string(),
                color_tag: "#E8CE00".to_string(),
                created_at: now.clone(),
                updated_at: now,
            });
            local_changed = true;
            remote_changed = true;
        }
    }

    // Stable deterministic ordering for vaults
    merged_vaults.sort_by(|a, b| {
        compare_timestamps(&a.created_at, &b.created_at).then_with(|| a.id.cmp(&b.id))
    });

    let surviving_vault_ids: HashSet<String> = merged_vaults.iter().map(|v| v.id.clone()).collect();
    let fallback_vault_id = merged_vaults[0].id.clone();

    // -------------------------------------------------------------------------
    // 2. Merge Items + Item Tombstones
    // -------------------------------------------------------------------------
    let mut item_tombstones = merge_tombstones(&local.deleted_items, &remote.deleted_items);
    let local_items: HashMap<&str, &VaultItem> =
        local.items.iter().map(|i| (i.id.as_str(), i)).collect();
    let remote_items: HashMap<&str, &VaultItem> =
        remote.items.iter().map(|i| (i.id.as_str(), i)).collect();

    let mut all_item_ids: Vec<String> = Vec::new();
    let mut seen_item_ids: HashSet<String> = HashSet::new();
    for item in local.items.iter().chain(remote.items.iter()) {
        if seen_item_ids.insert(item.id.clone()) {
            all_item_ids.push(item.id.clone());
        }
    }

    let mut merged_items: Vec<VaultItem> = Vec::new();
    let mut conflict_copies: Vec<VaultItem> = Vec::new();

    for iid in &all_item_ids {
        let li = local_items.get(iid.as_str()).copied();
        let ri = remote_items.get(iid.as_str()).copied();

        match (li, ri) {
            (Some(l), None) => {
                // Present only locally
                if let Some(del_ts) = item_tombstones.get(iid) {
                    if compare_timestamps(del_ts, &l.updated_at) != Ordering::Less {
                        // Remote deleted this item at or after our last edit
                        summary.deleted_from_remote += 1;
                        local_changed = true;
                        continue;
                    } else {
                        // Local edit is strictly newer than tombstone -> revive!
                        item_tombstones.remove(iid);
                    }
                }
                summary.pushed_to_remote += 1;
                remote_changed = true;
                merged_items.push(l.clone());
            }
            (None, Some(r)) => {
                // Present only remotely
                if let Some(del_ts) = item_tombstones.get(iid) {
                    if compare_timestamps(del_ts, &r.updated_at) != Ordering::Less {
                        // Local deleted this item at or after remote's last edit
                        summary.pushed_to_remote += 1;
                        remote_changed = true;
                        continue;
                    } else {
                        // Remote edit is strictly newer than tombstone -> revive!
                        item_tombstones.remove(iid);
                    }
                }
                summary.added_from_remote += 1;
                local_changed = true;
                merged_items.push(r.clone());
            }
            (Some(l), Some(r)) => {
                // Present on both sides — first check if a newer tombstone exists
                let latest_edit = max_timestamp(&l.updated_at, &r.updated_at);
                if let Some(del_ts) = item_tombstones.get(iid) {
                    if compare_timestamps(del_ts, &latest_edit) != Ordering::Less {
                        summary.deleted_from_remote += 1;
                        local_changed = true;
                        remote_changed = true;
                        continue;
                    } else {
                        item_tombstones.remove(iid);
                    }
                }

                // Identical content & timestamp: keep as-is
                if items_content_equal(l, r) {
                    let mut chosen = l.clone();
                    if compare_timestamps(&r.updated_at, &l.updated_at) == Ordering::Greater {
                        chosen.updated_at = r.updated_at.clone();
                    }
                    merged_items.push(chosen);
                    continue;
                }

                // Determine primary (newer updated_at wins; deterministic tie-break)
                let cmp = compare_timestamps(&l.updated_at, &r.updated_at);
                let local_is_primary = match cmp {
                    Ordering::Greater => true,
                    Ordering::Less => false,
                    Ordering::Equal => {
                        // Deterministic tie-breaker so both sides pick the same primary
                        let lj = serde_json::to_string(l).unwrap_or_default();
                        let rj = serde_json::to_string(r).unwrap_or_default();
                        lj >= rj
                    }
                };

                let (primary, secondary) = if local_is_primary { (l, r) } else { (r, l) };

                // Check if both sides modified after the last known common sync point
                let both_modified_concurrently = match common_sync_ts.as_deref() {
                    Some(sync_ts) => {
                        compare_timestamps(&l.updated_at, sync_ts) == Ordering::Greater
                            && compare_timestamps(&r.updated_at, sync_ts) == Ordering::Greater
                    }
                    None => true,
                };

                let mut merged = primary.clone();

                // Monotonic backup-code merge (always runs even without core conflict!)
                let (merged_codes, codes_changed) = merge_backup_codes(
                    &primary.backup_codes,
                    &secondary.backup_codes,
                    both_modified_concurrently,
                );
                merged.backup_codes = merged_codes;

                // Clean attachment merge by attachment.id
                let (merged_atts, atts_changed) = merge_attachments(
                    &primary.attachments,
                    &secondary.attachments,
                    both_modified_concurrently,
                );
                merged.attachments = merged_atts;

                // If both sides genuinely diverged in core fields concurrently, preserve losing side
                let core_diverged = item_core_diverged(l, r);
                if both_modified_concurrently && core_diverged {
                    let mut conflict_item = secondary.clone();
                    conflict_item.id = Uuid::new_v4().to_string();
                    conflict_item.title = conflict_copy_title(&secondary.title);
                    conflict_item.updated_at = latest_edit.clone();
                    conflict_copies.push(conflict_item);
                    summary.conflicts_preserved += 1;
                    summary.pushed_to_remote += 1;
                    local_changed = true;
                    remote_changed = true;
                }

                // Track directional changes accurately
                let differs_from_local = !items_content_equal(&merged, l);
                let differs_from_remote = !items_content_equal(&merged, r);

                if differs_from_local || (!local_is_primary && (codes_changed || atts_changed)) {
                    summary.updated_from_remote += 1;
                    local_changed = true;
                }
                if differs_from_remote {
                    if !(both_modified_concurrently && core_diverged) {
                        summary.pushed_to_remote += 1;
                    }
                    remote_changed = true;
                }

                merged_items.push(merged);
            }
            (None, None) => continue,
        }
    }

    merged_items.extend(conflict_copies);

    // Ensure every surviving item belongs to a surviving vault
    for item in &mut merged_items {
        if !surviving_vault_ids.contains(&item.vault_id) {
            item.vault_id = fallback_vault_id.clone();
            local_changed = true;
            remote_changed = true;
        }
    }

    merged_items.sort_by(|a, b| {
        compare_timestamps(&a.created_at, &b.created_at).then_with(|| a.id.cmp(&b.id))
    });

    // -------------------------------------------------------------------------
    // 3. Finalize Tombstones, Settings, Revision, & Metadata
    // -------------------------------------------------------------------------
    let deleted_vaults: Vec<Tombstone> = vault_tombstones
        .into_iter()
        .map(|(id, deleted_at)| Tombstone { id, deleted_at })
        .collect();
    let deleted_items: Vec<Tombstone> = item_tombstones
        .into_iter()
        .map(|(id, deleted_at)| Tombstone { id, deleted_at })
        .collect();

    if deleted_vaults != local.deleted_vaults || deleted_items != local.deleted_items {
        local_changed = true;
    }
    if deleted_vaults != remote.deleted_vaults || deleted_items != remote.deleted_items {
        remote_changed = true;
    }

    // Merge VaultSettings from whichever document was updated more recently
    let mut settings: VaultSettings =
        if compare_timestamps(&remote.updated_at, &local.updated_at) == Ordering::Greater {
            remote.settings.clone()
        } else {
            local.settings.clone()
        };
    if let Some(ref def_vid) = settings.default_vault_id {
        if !surviving_vault_ids.contains(def_vid) {
            settings.default_vault_id = Some(fallback_vault_id.clone());
        }
    } else {
        settings.default_vault_id = Some(fallback_vault_id);
    }

    let created_at = min_timestamp(&local.created_at, &remote.created_at);
    let updated_at = max_timestamp(&local.updated_at, &remote.updated_at);
    let base_rev = local.sync_revision.max(remote.sync_revision);
    let sync_revision = if local_changed || remote_changed {
        base_rev.saturating_add(1)
    } else {
        base_rev
    };

    let document = VaultDocument {
        schema_version: local.schema_version.max(remote.schema_version),
        vault_file_id: local.vault_file_id.clone(),
        created_at,
        updated_at,
        settings,
        vaults: merged_vaults,
        items: merged_items,
        deleted_vaults,
        deleted_items,
        sync_revision,
        last_synced_at: local.last_synced_at.clone().or_else(|| remote.last_synced_at.clone()),
        // Sync provider config is device-local so syncing with another device never clobbers paths/creds
        sync_config: local.sync_config.clone(),
    };

    MergeResult {
        document,
        summary,
        local_changed,
        remote_changed,
    }
}
