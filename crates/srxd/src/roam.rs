//! Pi Roam parity daemon RPC handlers (`0x00D9..=0x00E8`, `CapFlags::ROAM_PARITY_V1`).

use crate::{DaemonError, DaemonRuntime};
use srx_policy::{check_roam_elevation, sanitize_roam_handoff, scrub_roam_text};
use srx_proto::{
    MAX_ROAM_LIST_LIMIT, RoamCanvasOpDto, RoamCanvasOpReq, RoamHandoffResetReq,
    RoamHandoffResetResp, RoamInboxItemDto, RoamInboxRespondReq, RoamInheritMode,
    RoamInviteCreateReq, RoamInviteDto, RoamInviteListResp, RoamInviteRevokeReq, RoamOnboardingDto,
    RoamPlaceDto, RoamPlaceKind, RoamPlaceListReq, RoamPlaceListResp, RoamPresenceDto,
    RoamPresenceSyncReq, RoamPresenceSyncResp, RoamReadMarkReq, RoamRequestKind, RoamRole,
    RoamRoleSetReq, RoamRoleSetResp, RoamSearchMessagesReq, RoamSearchMessagesResp, RoamStepDto,
    RoamStepsInfoReq, RoamStepsInfoResp, RoamThingDto, RoamThingKind,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

const ROAM_PRESENCE_TTL_NS: i64 = 5 * 60 * 1_000_000_000;
const MAX_ROAM_INSTRUCTIONS_ITEMS: usize = 16;
const MAX_ROAM_INSTRUCTIONS_BYTES: usize = 8192;
const MAX_ROAM_STEP_NODES: usize = 32;

/// Resolved Pi Roam context attached to a live chat session.
#[derive(Debug, Clone, Default)]
pub(crate) struct RoamSessionContext {
    pub place_id: String,
    pub instructions: Vec<(String, String, Option<String>)>,
    pub latest_handoff: Option<(String, i64)>,
    pub chat_mode: String,
}

fn extract_instruction_body(payload_json: &str) -> String {
    let trimmed = payload_json.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return String::new();
    }
    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::Object(map)) => {
            for key in [
                "body",
                "text",
                "instructions",
                "content",
                "markdown",
                "prompt",
                "note",
            ] {
                if let Some(s) = map
                    .get(key)
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return s.to_owned();
                }
            }
            trimmed.to_owned()
        }
        Ok(serde_json::Value::String(s)) => s.trim().to_owned(),
        _ => trimmed.to_owned(),
    }
}

pub(crate) fn resolve_effective_things_daemon(
    places: &[RoamPlaceDto],
    things: &[RoamThingDto],
    target_place_id: &str,
) -> Vec<(RoamThingDto, Option<String>)> {
    let by_id: BTreeMap<&str, &RoamPlaceDto> =
        places.iter().map(|p| (p.place_id.as_str(), p)).collect();
    let mut chain: Vec<&str> = Vec::new();
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut cur = Some(target_place_id);
    while let Some(pid) = cur {
        if chain.len() >= 64 || !visited.insert(pid) {
            break;
        }
        chain.push(pid);
        let Some(place) = by_id.get(pid) else {
            break;
        };
        if !place.inherit_things {
            break;
        }
        cur = place.parent_id.as_deref();
    }
    chain.reverse();

    let mut effective: BTreeMap<(u8, String), (RoamThingDto, Option<String>)> = BTreeMap::new();
    for pid in chain {
        for t in things.iter().filter(|t| t.place_id == pid) {
            let key = (t.kind as u8, t.title.clone());
            match t.inherit_mode {
                RoamInheritMode::DisableHere => {
                    effective.remove(&key);
                }
                RoamInheritMode::Inherit | RoamInheritMode::OverrideHere => {
                    let inherited_from = (pid != target_place_id).then(|| pid.to_owned());
                    effective.insert(key, (t.clone(), inherited_from));
                }
            }
        }
    }
    effective.into_values().collect()
}

fn resolve_session_place_id(
    places: &[RoamPlaceDto],
    session_id: &str,
    worktree_id: Option<&str>,
) -> String {
    let sid = session_id.trim();
    if !sid.is_empty() && places.iter().any(|p| !p.archived && p.place_id == sid) {
        return sid.to_owned();
    }
    if let Some(wt) = worktree_id.map(str::trim).filter(|s| !s.is_empty())
        && places.iter().any(|p| !p.archived && p.place_id == wt)
    {
        return wt.to_owned();
    }
    "global".to_owned()
}

pub(crate) fn prompt_mentions_agent(prompt: &str) -> bool {
    let bytes = prompt.as_bytes();
    const TARGETS: &[&[u8]] = &[b"srx", b"agent", b"pi"];
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'@' {
            continue;
        }
        if i > 0 {
            let prev = bytes[i - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                continue;
            }
        }
        let rest = &bytes[i + 1..];
        for target in TARGETS {
            if rest.len() >= target.len() && rest[..target.len()].eq_ignore_ascii_case(target) {
                let after = rest.get(target.len()).copied();
                let boundary_ok = match after {
                    None => true,
                    Some(c) => !(c.is_ascii_alphanumeric() || c == b'_' || c == b'-'),
                };
                if boundary_ok {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) fn format_roam_instructions_preamble(ctx: &RoamSessionContext) -> Option<String> {
    if ctx.instructions.is_empty() {
        return None;
    }
    let mut out = format!("[Roam Place Instructions: {}]\n", ctx.place_id);
    for (title, body, src) in &ctx.instructions {
        if let Some(origin) = src {
            out.push_str(&format!("- {title} (from {origin}): {body}\n"));
        } else {
            out.push_str(&format!("- {title}: {body}\n"));
        }
    }
    Some(out.trim_end().to_owned())
}

fn compact_preview(raw: &str, max_chars: usize) -> String {
    let single = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.chars().count() <= max_chars {
        return single;
    }
    let mut out: String = single.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn presence_registry() -> &'static Mutex<BTreeMap<String, Vec<RoamPresenceDto>>> {
    static MAP: OnceLock<Mutex<BTreeMap<String, Vec<RoamPresenceDto>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

impl DaemonRuntime {
    fn lock_roam_kernel(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, srx_store::KernelStore>, DaemonError> {
        self.kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))
    }

    fn ensure_global_roam_place(&self, ts: i64) -> Result<(), DaemonError> {
        let k = self.lock_roam_kernel()?;
        let existing = k
            .list_roam_places(true, 10)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        if !existing.iter().any(|p| p.place_id == "global") {
            k.upsert_roam_place(
                &RoamPlaceDto {
                    place_id: "global".to_owned(),
                    parent_id: None,
                    kind: RoamPlaceKind::Global,
                    title: "Global".to_owned(),
                    private_flag: false,
                    inherit_things: true,
                    pinned: true,
                    archived: false,
                    updated_ns: ts,
                },
                ts,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        Ok(())
    }

    pub fn handle_roam_place_list(
        &self,
        req: &RoamPlaceListReq,
    ) -> Result<RoamPlaceListResp, DaemonError> {
        let ts = now_ns();
        self.ensure_global_roam_place(ts)?;
        let limit = if req.limit == 0 {
            MAX_ROAM_LIST_LIMIT
        } else {
            usize::from(req.limit).min(MAX_ROAM_LIST_LIMIT)
        };
        let k = self.lock_roam_kernel()?;
        let places = k
            .list_roam_places(req.include_archived, limit)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let things = k
            .list_roam_things(req.include_config_things, limit)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let truncated = places.len() >= limit || things.len() >= limit;
        Ok(RoamPlaceListResp {
            places,
            things,
            truncated,
        })
    }

    pub fn handle_roam_place_upsert(
        &self,
        req: &RoamPlaceDto,
    ) -> Result<RoamPlaceDto, DaemonError> {
        let place_id = req.place_id.trim();
        let parent_id = req
            .parent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if place_id.is_empty() || req.title.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "place_id and title must be non-empty".to_owned(),
            ));
        }
        if place_id == "global" && parent_id.is_some() {
            return Err(DaemonError::BadRequest(
                "global root place cannot have a parent".to_owned(),
            ));
        }
        if place_id == "global" && req.archived {
            return Err(DaemonError::BadRequest(
                "global root place cannot be archived".to_owned(),
            ));
        }
        if parent_id == Some(place_id) {
            return Err(DaemonError::BadRequest(
                "place cannot be its own parent".to_owned(),
            ));
        }
        let ts = now_ns();
        self.ensure_global_roam_place(ts)?;
        let mut stored = req.clone();
        stored.place_id = place_id.to_owned();
        stored.parent_id = parent_id.map(str::to_owned);
        let (clean_title, _) = scrub_roam_text(&stored.title);
        stored.title = clean_title;
        stored.updated_ns = ts;
        {
            let k = self.lock_roam_kernel()?;
            if let Some(pid) = parent_id {
                let existing = k
                    .list_roam_places(true, MAX_ROAM_LIST_LIMIT)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                let mut cur = Some(pid);
                let mut visited = std::collections::BTreeSet::new();
                while let Some(anc_id) = cur {
                    if anc_id == place_id {
                        return Err(DaemonError::BadRequest(
                            "place parent would create a cycle".to_owned(),
                        ));
                    }
                    if visited.len() >= 64 || !visited.insert(anc_id) {
                        break;
                    }
                    cur = existing
                        .iter()
                        .find(|p| p.place_id == anc_id)
                        .and_then(|p| p.parent_id.as_deref());
                }
            }
            k.upsert_roam_place(&stored, ts)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        self.publish_daemon_event(
            "roam.place",
            serde_json::json!({ "place_id": stored.place_id, "title": stored.title }).to_string(),
        );
        Ok(stored)
    }

    pub fn handle_roam_thing_upsert(
        &self,
        req: &RoamThingDto,
    ) -> Result<RoamThingDto, DaemonError> {
        let thing_id = req.thing_id.trim();
        let place_id = req.place_id.trim();
        if thing_id.is_empty() || place_id.is_empty() {
            return Err(DaemonError::BadRequest(
                "thing_id and place_id must be non-empty".to_owned(),
            ));
        }
        if thing_id.starts_with("plugin:") {
            return Err(DaemonError::BadRequest(
                "thing_id prefix 'plugin:' is reserved for daemon plugin overrides".to_owned(),
            ));
        }
        if req.title.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "thing title must be non-empty".to_owned(),
            ));
        }
        if req.payload_json.len() > srx_proto::MAX_ROAM_INLINE_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "thing payload_json exceeds {} bytes",
                srx_proto::MAX_ROAM_INLINE_BYTES
            )));
        }
        let ts = now_ns();
        if place_id == "global" {
            self.ensure_global_roam_place(ts)?;
        }
        let mut stored = req.clone();
        stored.thing_id = thing_id.to_owned();
        stored.place_id = place_id.to_owned();
        let (clean_title, _) = scrub_roam_text(&stored.title);
        let (clean_payload, _) = scrub_roam_text(&stored.payload_json);
        stored.title = clean_title;
        stored.payload_json = clean_payload;
        stored.updated_ns = ts;
        self.lock_roam_kernel()?
            .upsert_roam_thing(&stored, ts)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        Ok(stored)
    }

    pub fn handle_roam_role_set(
        &self,
        req: &RoamRoleSetReq,
    ) -> Result<RoamRoleSetResp, DaemonError> {
        if req.is_tv_kiosk {
            return Err(DaemonError::BadRequest(
                "TV kiosk read-only surface cannot modify roles".to_owned(),
            ));
        }
        let ts = now_ns();
        if let Some(slug) = req
            .invite_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if req.principal_id.trim().is_empty() {
                return Err(DaemonError::BadRequest(
                    "principal_id must be non-empty to redeem an invite".to_owned(),
                ));
            }
            let resp = self
                .lock_roam_kernel()?
                .redeem_roam_invite(slug, req.principal_id.trim(), &req.principal_kind, ts)
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
            self.publish_daemon_event(
                "roam.invite",
                serde_json::json!({
                    "slug": slug,
                    "place_id": resp.place_id,
                    "principal_id": resp.principal_id,
                    "action": "redeem",
                })
                .to_string(),
            );
            return Ok(resp);
        }
        let place_id = req.place_id.trim();
        let principal_id = req.principal_id.trim();
        if place_id.is_empty() || principal_id.is_empty() {
            return Err(DaemonError::BadRequest(
                "place_id and principal_id must be non-empty".to_owned(),
            ));
        }
        let principal_kind = {
            let k = req.principal_kind.trim();
            if k.is_empty() { "person" } else { k }
        };
        let has_receipt = req
            .approval_receipt_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        check_roam_elevation(req.role, has_receipt, req.is_tv_kiosk)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        self.lock_roam_kernel()?
            .set_roam_place_role(place_id, principal_id, principal_kind, req.role, ts)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        self.publish_daemon_event(
            "roam.role",
            serde_json::json!({
                "place_id": place_id,
                "principal_id": principal_id,
                "role": req.role as u8,
            })
            .to_string(),
        );
        Ok(RoamRoleSetResp {
            place_id: place_id.to_owned(),
            principal_id: principal_id.to_owned(),
            role: req.role,
            accepted: true,
        })
    }

    pub fn handle_roam_invite_create(
        &self,
        req: &RoamInviteCreateReq,
    ) -> Result<RoamInviteDto, DaemonError> {
        if req.is_tv_kiosk {
            return Err(DaemonError::BadRequest(
                "TV kiosk read-only surface cannot create invites".to_owned(),
            ));
        }
        let scope_place_id = req.scope_place_id.trim();
        if scope_place_id.is_empty() {
            return Err(DaemonError::BadRequest(
                "invite scope_place_id must be non-empty".to_owned(),
            ));
        }
        if req.role == RoamRole::Admin {
            return Err(DaemonError::BadRequest(
                "Invite links cannot grant Admin directly".to_owned(),
            ));
        }
        if req.role == RoamRole::None {
            return Err(DaemonError::BadRequest(
                "Invite links must grant Viewer, Participant, or Editor".to_owned(),
            ));
        }
        let ttl_secs = req.ttl_secs.clamp(60, 90 * 24 * 3600);
        let ts = now_ns();
        if scope_place_id == "global" {
            self.ensure_global_roam_place(ts)?;
        }
        {
            let places = self
                .lock_roam_kernel()?
                .list_roam_places(true, MAX_ROAM_LIST_LIMIT)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            match places.iter().find(|p| p.place_id == scope_place_id) {
                None => {
                    return Err(DaemonError::BadRequest(format!(
                        "invite scope_place_id '{scope_place_id}' does not exist"
                    )));
                }
                Some(p) if p.archived => {
                    return Err(DaemonError::BadRequest(format!(
                        "cannot create invite for archived place '{scope_place_id}'"
                    )));
                }
                Some(_) => {}
            }
        }
        let inv = RoamInviteDto {
            invite_id: format!("inv-{}", Uuid::now_v7().simple()),
            slug: format!("r-{}", &Uuid::now_v7().simple().to_string()[20..]),
            scope_place_id: scope_place_id.to_owned(),
            scope_thing_id: req.scope_thing_id.clone(),
            role: req.role,
            max_uses: req.max_uses,
            used_count: 0,
            expires_ns: ts.saturating_add((ttl_secs as i64).saturating_mul(1_000_000_000)),
            revoked_ns: None,
        };
        self.lock_roam_kernel()?
            .create_roam_invite(&inv, ts)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        self.publish_daemon_event(
            "roam.invite",
            serde_json::json!({ "invite_id": inv.invite_id, "action": "create" }).to_string(),
        );
        Ok(inv)
    }

    pub fn handle_roam_invite_revoke(
        &self,
        req: &RoamInviteRevokeReq,
    ) -> Result<bool, DaemonError> {
        if req.is_tv_kiosk {
            return Err(DaemonError::BadRequest(
                "TV kiosk read-only surface cannot revoke invites".to_owned(),
            ));
        }
        let invite_id = req.invite_id.trim();
        if invite_id.is_empty() {
            return Err(DaemonError::BadRequest(
                "invite_id must be non-empty".to_owned(),
            ));
        }
        let ts = now_ns();
        let revoked = self
            .lock_roam_kernel()?
            .revoke_roam_invite(invite_id, ts)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        if revoked {
            self.publish_daemon_event(
                "roam.invite",
                serde_json::json!({ "invite_id": invite_id, "action": "revoke" }).to_string(),
            );
        }
        Ok(revoked)
    }

    pub fn handle_roam_invite_list(&self) -> Result<RoamInviteListResp, DaemonError> {
        let invites = self
            .lock_roam_kernel()?
            .list_roam_invites(MAX_ROAM_LIST_LIMIT)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        Ok(RoamInviteListResp { invites })
    }

    pub fn handle_roam_presence_sync(
        &self,
        req: &RoamPresenceSyncReq,
    ) -> Result<RoamPresenceSyncResp, DaemonError> {
        let sid = req.session_id.trim();
        if sid.is_empty() {
            return Err(DaemonError::BadRequest(
                "presence session_id must be non-empty".to_owned(),
            ));
        }
        let ts = now_ns();
        let (snapshot, changed) = {
            let mut map = presence_registry()
                .lock()
                .map_err(|_| DaemonError::Store("presence lock poisoned".to_owned()))?;
            let Some(m) = &req.member else {
                let out = if let Some(members) = map.get_mut(sid) {
                    members
                        .retain(|cur| ts.saturating_sub(cur.last_seen_ns) <= ROAM_PRESENCE_TTL_NS);
                    let snap = members.clone();
                    if members.is_empty() {
                        map.remove(sid);
                    }
                    snap
                } else {
                    Vec::new()
                };
                return Ok(RoamPresenceSyncResp {
                    session_id: sid.to_owned(),
                    members: out,
                });
            };
            let pid = m.principal_id.trim();
            if pid.is_empty() {
                return Err(DaemonError::BadRequest(
                    "presence principal_id must be non-empty".to_owned(),
                ));
            }
            map.retain(|_, v| {
                v.retain(|cur| ts.saturating_sub(cur.last_seen_ns) <= ROAM_PRESENCE_TTL_NS);
                !v.is_empty()
            });
            let snap = if m.last_seen_ns < 0 {
                if let Some(members) = map.get_mut(sid) {
                    members.retain(|cur| cur.principal_id != pid);
                    let snap = members.clone();
                    if members.is_empty() {
                        map.remove(sid);
                    }
                    snap
                } else {
                    Vec::new()
                }
            } else {
                if !map.contains_key(sid) && map.len() >= 256 {
                    return Err(DaemonError::BadRequest(
                        "presence session capacity reached".to_owned(),
                    ));
                }
                let members = map.entry(sid.to_owned()).or_default();
                let mut next = m.clone();
                next.principal_id = pid.to_owned();
                let (clean_name, _) = scrub_roam_text(&next.display_name);
                next.display_name = clean_name.chars().take(128).collect();
                next.last_seen_ns = ts;
                if let Some(slot) = members.iter_mut().find(|cur| cur.principal_id == pid) {
                    *slot = next;
                } else if members.len() < 64 {
                    members.push(next);
                }
                members.clone()
            };
            (snap, true)
        };
        if changed {
            self.publish_daemon_event(
                "roam.presence",
                serde_json::json!({ "session_id": sid, "count": snapshot.len() }).to_string(),
            );
        }
        Ok(RoamPresenceSyncResp {
            session_id: sid.to_owned(),
            members: snapshot,
        })
    }

    pub fn handle_roam_read_mark(&self, req: &RoamReadMarkReq) -> Result<(), DaemonError> {
        let sid = req.session_id.trim();
        let pid = req.principal_id.trim();
        if sid.is_empty() || pid.is_empty() {
            return Err(DaemonError::BadRequest(
                "session_id and principal_id are required".to_owned(),
            ));
        }
        let ts = now_ns();
        self.lock_roam_kernel()?
            .set_roam_read_mark(sid, pid, req.last_answered_ns, ts)
            .map_err(|e| DaemonError::Store(e.to_string()))
    }

    pub fn handle_roam_inbox_list(&self) -> Result<Vec<RoamInboxItemDto>, DaemonError> {
        self.lock_roam_kernel()?
            .list_roam_inbox_requests(MAX_ROAM_LIST_LIMIT)
            .map_err(|e| DaemonError::Store(e.to_string()))
    }

    pub fn handle_roam_inbox_respond(
        &self,
        req: &RoamInboxRespondReq,
    ) -> Result<RoamInboxItemDto, DaemonError> {
        if req.is_tv_kiosk {
            return Err(DaemonError::BadRequest(
                "TV kiosk read-only surface cannot answer inbox requests".to_owned(),
            ));
        }
        let ts = now_ns();
        if req.decision.trim().eq_ignore_ascii_case("create") {
            let raw_title = req.title.as_deref().unwrap_or("").trim();
            if raw_title.is_empty() {
                return Err(DaemonError::BadRequest(
                    "Inbox request title must be non-empty".to_owned(),
                ));
            }
            let (scrubbed_title, _) = srx_policy::scrub_roam_text(raw_title);
            let (scrubbed_note, _) = srx_policy::scrub_roam_text(req.response_text.trim());
            let request_id = if req.request_id.trim().is_empty() {
                format!("inbox-{}", Uuid::now_v7().simple())
            } else {
                req.request_id.trim().to_owned()
            };
            let place_id = req
                .place_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("global")
                .to_owned();
            let session_id = req
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default")
                .to_owned();
            let item = RoamInboxItemDto {
                request_id,
                place_id,
                session_id,
                kind: req.kind.unwrap_or(RoamRequestKind::Question),
                title: scrubbed_title,
                detail_json: serde_json::json!({ "note": scrubbed_note }).to_string(),
                status: "pending".to_owned(),
                created_ns: ts,
                resolved_ns: None,
            };
            self.lock_roam_kernel()?
                .insert_roam_inbox_request(&item, ts)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            self.publish_daemon_event(
                "roam.inbox",
                serde_json::json!({ "request_id": item.request_id, "action": "created" })
                    .to_string(),
            );
            return Ok(item);
        }
        let request_id = req.request_id.trim();
        if request_id.is_empty() {
            return Err(DaemonError::BadRequest(
                "request_id must be non-empty".to_owned(),
            ));
        }
        let target_role = req.granted_role.unwrap_or(RoamRole::None);
        let status = match req.decision.trim().to_ascii_lowercase().as_str() {
            "submitted" | "submit" | "approve" | "approved" | "grant" => "submitted",
            "declined" | "decline" | "deny" | "denied" | "reject" | "rejected" => "declined",
            other => {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid inbox decision '{other}'"
                )));
            }
        };
        if status == "submitted" && target_role == RoamRole::Admin {
            let has_receipt = req
                .approval_receipt_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            check_roam_elevation(target_role, has_receipt, false)
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        }
        let resolved = {
            let k = self.lock_roam_kernel()?;
            let res = k
                .resolve_roam_inbox_request(request_id, status, ts)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let Some(item) = res else {
                return Err(DaemonError::BadRequest(format!(
                    "Unknown inbox request '{request_id}'"
                )));
            };
            if item.kind == RoamRequestKind::Elevation
                && status == "submitted"
                && target_role != RoamRole::None
            {
                k.set_roam_place_role(&item.place_id, "agent", "agent", target_role, ts)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
            }
            item
        };
        self.publish_daemon_event(
            "roam.inbox",
            serde_json::json!({ "request_id": resolved.request_id, "status": status }).to_string(),
        );
        Ok(resolved)
    }

    pub(crate) fn resolve_roam_context_for_session(
        &self,
        session_id: &str,
        worktree_id: Option<&str>,
    ) -> RoamSessionContext {
        let (places, things, latest_handoff) = match self.lock_roam_kernel() {
            Ok(k) => (
                k.list_roam_places(false, MAX_ROAM_LIST_LIMIT)
                    .unwrap_or_default(),
                k.list_roam_things(true, MAX_ROAM_LIST_LIMIT)
                    .unwrap_or_default(),
                k.latest_roam_handoff_for_session(session_id).ok().flatten(),
            ),
            Err(_) => (Vec::new(), Vec::new(), None),
        };
        let place_id = resolve_session_place_id(&places, session_id, worktree_id);
        let resolved = resolve_effective_things_daemon(&places, &things, &place_id);
        let mut instructions = Vec::new();
        let mut total_bytes = 0usize;
        for (thing, inherited_from) in resolved {
            if thing.kind != RoamThingKind::Instructions {
                continue;
            }
            if instructions.len() >= MAX_ROAM_INSTRUCTIONS_ITEMS {
                break;
            }
            let body = extract_instruction_body(&thing.payload_json);
            if body.is_empty() {
                continue;
            }
            let body_bytes = body.len();
            if total_bytes.saturating_add(body_bytes) > MAX_ROAM_INSTRUCTIONS_BYTES {
                break;
            }
            total_bytes = total_bytes.saturating_add(body_bytes);
            instructions.push((thing.title, body, inherited_from));
        }
        let chat_mode = self
            .handle_settings_get()
            .map(|s| s.roam_chat_mode_default.trim().to_ascii_lowercase())
            .unwrap_or_else(|_| "auto".to_owned());
        RoamSessionContext {
            place_id,
            instructions,
            latest_handoff,
            chat_mode,
        }
    }

    pub fn handle_roam_steps_info(
        &self,
        req: &RoamStepsInfoReq,
    ) -> Result<RoamStepsInfoResp, DaemonError> {
        let sid = {
            let s = req.session_id.trim();
            if s.is_empty() { "default" } else { s }
        };
        let (inbox, places, things, invites, sess_row, sess_nodes, direct_handoff) = {
            let k = self.lock_roam_kernel()?;
            let (sess_row, sess_nodes) =
                if let Ok(uuid_bytes) = crate::opencode::parse_uuid16(sid, "session_id") {
                    let row = k.get_chat_session(uuid_bytes).ok().flatten();
                    let nodes = if row.is_some() {
                        k.list_session_nodes(uuid_bytes).unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    (row, nodes)
                } else if sid == "default" {
                    let first = k.list_chat_sessions(1).ok().and_then(|mut rows| rows.pop());
                    let nodes = match first.as_ref() {
                        Some(row) => k.list_session_nodes(row.session_id).unwrap_or_default(),
                        None => Vec::new(),
                    };
                    (first, nodes)
                } else {
                    (None, Vec::new())
                };
            (
                k.list_roam_inbox_requests(MAX_ROAM_LIST_LIMIT)
                    .unwrap_or_default(),
                k.list_roam_places(true, MAX_ROAM_LIST_LIMIT)
                    .unwrap_or_default(),
                k.list_roam_things(true, MAX_ROAM_LIST_LIMIT)
                    .unwrap_or_default(),
                k.list_roam_invites(MAX_ROAM_LIST_LIMIT).unwrap_or_default(),
                sess_row,
                sess_nodes,
                k.latest_roam_handoff_for_session(sid).ok().flatten(),
            )
        };
        let effective_sid = sess_row
            .as_ref()
            .map(|r| Uuid::from_bytes(r.session_id).to_string())
            .unwrap_or_else(|| sid.to_owned());
        let sess_worktree_id = sess_row.as_ref().and_then(|r| r.worktree_id.as_deref());
        let active_places_only: Vec<RoamPlaceDto> =
            places.iter().filter(|p| !p.archived).cloned().collect();
        let active_place_id =
            resolve_session_place_id(&active_places_only, &effective_sid, sess_worktree_id);
        let (canvas_ops, effective_handoff) = {
            let k = self.lock_roam_kernel()?;
            let ops = k
                .list_roam_canvas_ops(&active_place_id, MAX_ROAM_LIST_LIMIT)
                .unwrap_or_default();
            let h = if effective_sid != sid {
                k.latest_roam_handoff_for_session(&effective_sid)
                    .ok()
                    .flatten()
                    .or(direct_handoff)
            } else {
                direct_handoff
            };
            (ops, h)
        };
        let resolved_things =
            resolve_effective_things_daemon(&active_places_only, &things, &active_place_id);
        let instr_titles: Vec<String> = resolved_things
            .iter()
            .filter(|(t, _)| t.kind == RoamThingKind::Instructions)
            .take(4)
            .map(|(t, _)| t.title.clone())
            .collect();
        let instr_count = resolved_things
            .iter()
            .filter(|(t, _)| t.kind == RoamThingKind::Instructions)
            .count();

        let total_nodes = sess_nodes.len();
        let active_window_nodes = match effective_handoff.as_ref() {
            Some((_, cut_ns)) => sess_nodes.iter().filter(|n| n.created_ns > *cut_ns).count(),
            None => total_nodes,
        };
        let tail_start = total_nodes.saturating_sub(MAX_ROAM_STEP_NODES);
        // Hydrate CAS payloads outside the kernel_db lock.
        let hydrated_turns: Vec<(u32, String, String, Option<String>)> = sess_nodes[tail_start..]
            .iter()
            .map(|node| {
                let payload = self.read_chat_cas(&node.payload_cas);
                let role = match payload.role.trim().to_ascii_lowercase().as_str() {
                    "user" => "user".to_owned(),
                    "assistant" => "assistant".to_owned(),
                    other => other.to_owned(),
                };
                (node.turn_index, role, payload.content, payload.model_id)
            })
            .collect();

        let plugin_list = self.handle_roam_plugin_list().ok();
        let active_plugins = plugin_list.as_ref().map_or(0, |p| p.active_count);
        let off_plugins = plugin_list.as_ref().map_or(0, |p| p.off_count);
        let refused_plugins = plugin_list.as_ref().map_or(0, |p| p.refused_count);
        let active_places = places.iter().filter(|p| !p.archived).count();
        let archived_places = places.len().saturating_sub(active_places);
        let pending_inbox = inbox.iter().filter(|i| i.status == "pending").count();
        let ts = now_ns();
        let active_invites = invites
            .iter()
            .filter(|i| {
                i.revoked_ns.is_none()
                    && (i.expires_ns <= 0 || ts < i.expires_ns)
                    && (i.max_uses == 0 || i.used_count < i.max_uses)
            })
            .count();
        let presence_count = presence_registry()
            .lock()
            .ok()
            .map(|mut map| {
                if let Some(members) = map.get_mut(sid) {
                    members
                        .retain(|cur| ts.saturating_sub(cur.last_seen_ns) <= ROAM_PRESENCE_TTL_NS);
                    let len = members.len();
                    if members.is_empty() {
                        map.remove(sid);
                    }
                    len
                } else {
                    0
                }
            })
            .unwrap_or(0);
        let chat_mode = self
            .handle_settings_get()
            .map(|s| s.roam_chat_mode_default.trim().to_ascii_lowercase())
            .unwrap_or_else(|_| "auto".to_owned());

        let mut steps = vec![
            RoamStepDto {
                step_index: 0,
                kind: "context".to_owned(),
                label: format!(
                    "Hydrated {active_places} active place(s) and {} thing(s) ({} effective in {active_place_id})",
                    things.len(),
                    resolved_things.len()
                ),
                status: "done".to_owned(),
                duration_ms: 4,
            },
            RoamStepDto {
                step_index: 1,
                kind: "plugins".to_owned(),
                label: format!(
                    "Verified {active_plugins} active plugin(s), {off_plugins} off, {refused_plugins} refused"
                ),
                status: "done".to_owned(),
                duration_ms: 2,
            },
        ];
        if let Some((ref summary, _)) = effective_handoff {
            let step_index = u32::try_from(steps.len()).unwrap_or(u32::MAX);
            steps.push(RoamStepDto {
                step_index,
                kind: "handoff".to_owned(),
                label: format!("Handoff reset · {}", compact_preview(summary, 72)),
                status: "done".to_owned(),
                duration_ms: 1,
            });
        }
        for (turn_idx, role, content, model_id) in hydrated_turns {
            let step_index = u32::try_from(steps.len()).unwrap_or(u32::MAX);
            let who = if role == "assistant" {
                model_id
                    .as_deref()
                    .filter(|m| !m.is_empty())
                    .unwrap_or("assistant")
            } else {
                role.as_str()
            };
            let label = format!(
                "Turn {turn_idx} ({who}) · {}",
                compact_preview(&content, 80)
            );
            steps.push(RoamStepDto {
                step_index,
                kind: role,
                label,
                status: "done".to_owned(),
                duration_ms: 1,
            });
        }

        let session_label = sess_row
            .as_ref()
            .map(|r| {
                let t = r.title.trim();
                if t.is_empty() { "untitled" } else { t }
            })
            .unwrap_or("idle");
        let instr_suffix = if instr_titles.is_empty() {
            String::new()
        } else {
            format!(" [{}]", instr_titles.join(", "))
        };
        let handoff_badge = if effective_handoff.is_some() {
            " · handoff active"
        } else {
            ""
        };

        Ok(RoamStepsInfoResp {
            session_id: sid.to_owned(),
            steps,
            overview: format!(
                "Session {sid} ({session_label} · {total_nodes} turn(s)) · {active_places} active / {archived_places} archived places · {} things · {active_invites} active invites",
                things.len(),
            ),
            trace_summary: format!(
                "Place {active_place_id} · Chat mode: {chat_mode} · All Roam RPCs correlated via EXT_TAG_TRACE_CTX"
            ),
            prompt_summary: format!(
                "Place {active_place_id} · {instr_count} effective instruction(s){instr_suffix} · {active_plugins} active plugin(s)"
            ),
            context_summary: format!(
                "Context window: {active_window_nodes}/{total_nodes} turn(s){handoff_badge} · Pending Inbox: {pending_inbox} · Presence: {presence_count} · Canvas ops ({active_place_id}): {}",
                canvas_ops.len()
            ),
            data_summary: format!(
                "SQLite STRICT Roam tables active ({} places, {} things, {} invites, {} inbox, {total_nodes} session nodes)",
                places.len(),
                things.len(),
                invites.len(),
                inbox.len()
            ),
            tasks_summary: if pending_inbox == 0 {
                "No pending Inbox approvals".to_owned()
            } else {
                format!("{pending_inbox} pending Inbox approval(s)")
            },
        })
    }

    pub fn handle_roam_canvas_op(
        &self,
        req: &RoamCanvasOpReq,
    ) -> Result<Vec<RoamCanvasOpDto>, DaemonError> {
        let place_id = req.place_id.trim();
        if place_id.is_empty() {
            return Err(DaemonError::BadRequest(
                "canvas place_id must be non-empty".to_owned(),
            ));
        }
        let author_id = req.author_id.trim();
        let action = req.action.trim().to_ascii_lowercase();
        if !matches!(action.as_str(), "list" | "undo" | "append" | "add") {
            return Err(DaemonError::BadRequest(format!(
                "Unknown canvas action '{action}'; expected list, append, add, or undo"
            )));
        }
        if req.is_tv_kiosk && action != "list" {
            return Err(DaemonError::BadRequest(
                "TV kiosk read-only surface cannot edit canvas".to_owned(),
            ));
        }
        if action != "list" && author_id.is_empty() {
            return Err(DaemonError::BadRequest(
                "canvas author_id must be non-empty".to_owned(),
            ));
        }
        let ts = now_ns();
        let ops = {
            let k = self.lock_roam_kernel()?;
            match action.as_str() {
                "undo" => {
                    k.undo_last_roam_canvas_op(place_id, author_id)
                        .map_err(|e| DaemonError::Store(e.to_string()))?;
                }
                "append" | "add" => {
                    if req.payload_json.len() > 8192 {
                        return Err(DaemonError::BadRequest(
                            "canvas op payload exceeds 8192 bytes".to_owned(),
                        ));
                    }
                    let (clean_payload, _) = scrub_roam_text(&req.payload_json);
                    let op = RoamCanvasOpDto {
                        op_id: format!("op-{}", Uuid::now_v7().simple()),
                        place_id: place_id.to_owned(),
                        author_id: author_id.to_owned(),
                        tool: req.tool,
                        payload_json: clean_payload,
                        undone: false,
                        created_ns: ts,
                    };
                    k.append_roam_canvas_op(&op)
                        .map_err(|e| DaemonError::Store(e.to_string()))?;
                }
                _ => {}
            }
            k.list_roam_canvas_ops(place_id, MAX_ROAM_LIST_LIMIT)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        if matches!(action.as_str(), "undo" | "append" | "add") {
            self.publish_daemon_event(
                "roam.canvas",
                serde_json::json!({ "place_id": place_id, "action": action }).to_string(),
            );
        }
        Ok(ops)
    }

    pub fn handle_roam_handoff_reset(
        &self,
        req: &RoamHandoffResetReq,
    ) -> Result<RoamHandoffResetResp, DaemonError> {
        if req.is_tv_kiosk {
            return Err(DaemonError::BadRequest(
                "TV kiosk read-only surface cannot trigger handoff".to_owned(),
            ));
        }
        let sid = req.session_id.trim();
        if sid.is_empty() {
            return Err(DaemonError::BadRequest(
                "handoff session_id must be non-empty".to_owned(),
            ));
        }
        if req.summary.trim().is_empty() {
            return Err(DaemonError::BadRequest(
                "handoff summary must be non-empty".to_owned(),
            ));
        }
        let (scrubbed, redacted) = sanitize_roam_handoff(&req.summary)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        let ts = now_ns();
        let k = self.lock_roam_kernel()?;
        let places = k
            .list_roam_places(false, MAX_ROAM_LIST_LIMIT)
            .unwrap_or_default();
        let target_place_id = resolve_session_place_id(&places, sid, None);
        k.index_roam_message(
            &format!("handoff-{}", Uuid::now_v7().simple()),
            sid,
            &target_place_id,
            "handoff",
            &scrubbed,
            ts,
        )
        .map_err(|e| DaemonError::Store(e.to_string()))?;
        Ok(RoamHandoffResetResp {
            session_id: sid.to_owned(),
            scrubbed_bytes: scrubbed.len(),
            secrets_redacted: redacted,
            prior_messages_preserved: true,
        })
    }

    pub fn handle_roam_search_messages(
        &self,
        req: &RoamSearchMessagesReq,
    ) -> Result<RoamSearchMessagesResp, DaemonError> {
        let (clean_q, _) = scrub_roam_text(&req.query);
        let limit = if req.limit == 0 {
            50
        } else {
            usize::from(req.limit).min(MAX_ROAM_LIST_LIMIT)
        };
        let hits = self
            .lock_roam_kernel()?
            .search_roam_messages(&clean_q, req.place_id.as_deref(), limit)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let truncated = hits.len() >= limit;
        Ok(RoamSearchMessagesResp { hits, truncated })
    }

    pub fn handle_roam_onboarding_sync(
        &self,
        req: &RoamOnboardingDto,
    ) -> Result<RoamOnboardingDto, DaemonError> {
        let profile = if req.profile_id.trim().is_empty() {
            "default"
        } else {
            req.profile_id.trim()
        };
        let ts = now_ns();
        let k = self.lock_roam_kernel()?;
        if req.reset {
            let zero = RoamOnboardingDto {
                profile_id: profile.to_owned(),
                completed_mask: 0,
                current_step: 0,
                dismissed: false,
                reset: false,
                updated_ns: ts,
            };
            k.upsert_roam_onboarding(&zero, ts)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            return Ok(zero);
        }
        let masked = req.completed_mask & 0x0FFF;
        if masked != 0 || req.current_step != 0 || req.dismissed {
            let mut next = req.clone();
            next.profile_id = profile.to_owned();
            next.completed_mask = masked;
            next.current_step = next.current_step.min(11);
            next.reset = false;
            next.updated_ns = ts;
            k.upsert_roam_onboarding(&next, ts)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            return Ok(next);
        }
        k.get_roam_onboarding(profile)
            .map_err(|e| DaemonError::Store(e.to_string()))
    }

    fn restrictive_roam_plugin_policy() -> srx_proto::RoamPluginDevicePolicyDto {
        srx_proto::RoamPluginDevicePolicyDto {
            own_folder: false,
            allow_sources: Vec::new(),
            required_plugins: Vec::new(),
            denied_plugins: Vec::new(),
        }
    }

    fn read_roam_regular_file_bounded(
        path: &std::path::Path,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        use std::io::Read as _;
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("non-regular or symlinked file refused".to_owned());
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(srx_sys::UNIX_O_NOFOLLOW | srx_sys::UNIX_O_NONBLOCK);
        }
        let file = opts.open(path).map_err(|e| e.to_string())?;
        let opened_meta = file.metadata().map_err(|e| e.to_string())?;
        if !opened_meta.file_type().is_file() {
            return Err("non-regular file refused".to_owned());
        }
        if opened_meta.len() > max_bytes as u64 {
            return Err(format!("file exceeds {max_bytes} byte limit"));
        }
        let mut buf = Vec::new();
        file.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        if buf.len() > max_bytes {
            return Err(format!("file exceeds {max_bytes} byte limit"));
        }
        Ok(Some(buf))
    }

    fn is_non_symlink_dir(path: &std::path::Path) -> bool {
        std::fs::symlink_metadata(path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
    }

    fn is_valid_roam_subdoc_name(sub: &str) -> bool {
        !sub.is_empty()
            && sub.len() <= 128
            && !sub.starts_with('.')
            && !sub.contains("..")
            && sub
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }

    fn load_roam_plugin_device_policy(&self) -> srx_proto::RoamPluginDevicePolicyDto {
        let path = self.config.state_dir.join("device-policy.json");
        match Self::read_roam_regular_file_bounded(&path, srx_proto::ROAM_MANIFEST_MAX_BYTES) {
            Ok(None) => srx_proto::RoamPluginDevicePolicyDto::default(),
            Ok(Some(raw)) => serde_json::from_slice(&raw)
                .unwrap_or_else(|_| Self::restrictive_roam_plugin_policy()),
            Err(_) => Self::restrictive_roam_plugin_policy(),
        }
    }

    fn scan_single_roam_plugin_folder(
        path: &std::path::Path,
        fallback_name: &str,
        source: srx_proto::RoamPluginSourceKind,
        policy: &srx_proto::RoamPluginDevicePolicyDto,
        candidates: &mut Vec<(
            srx_proto::RoamPluginSourceKind,
            String,
            srx_proto::RoamPluginManifestDto,
        )>,
        warnings_by_path: &mut std::collections::BTreeMap<String, Vec<String>>,
        refused: &mut Vec<srx_proto::RoamPluginRowDto>,
    ) {
        let manifest_path = path.join("plugin.json");
        let disp = path.display().to_string();
        let raw = match Self::read_roam_regular_file_bounded(
            &manifest_path,
            srx_proto::ROAM_MANIFEST_MAX_BYTES,
        ) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                refused.push(srx_proto::RoamPluginRowDto {
                    name: fallback_name.to_owned(),
                    title: fallback_name.to_owned(),
                    description: "Missing readable plugin.json.".to_owned(),
                    version: None,
                    source,
                    path: disp,
                    required: false,
                    enabled: false,
                    verdict: srx_proto::RoamPluginVerdict::Refused,
                    requires: Vec::new(),
                    warnings: Vec::new(),
                    reason: Some("missing plugin.json".to_owned()),
                });
                return;
            }
            Err(err) => {
                refused.push(srx_proto::RoamPluginRowDto {
                    name: fallback_name.to_owned(),
                    title: fallback_name.to_owned(),
                    description: "Refused plugin.json.".to_owned(),
                    version: None,
                    source,
                    path: disp,
                    required: false,
                    enabled: false,
                    verdict: srx_proto::RoamPluginVerdict::Refused,
                    requires: Vec::new(),
                    warnings: Vec::new(),
                    reason: Some(err),
                });
                return;
            }
        };
        match srx_policy::validate_roam_plugin_manifest(&raw, false, policy) {
            Ok((manifest, warnings)) => {
                if !warnings.is_empty() {
                    warnings_by_path.insert(disp.clone(), warnings);
                }
                candidates.push((source, disp, manifest));
            }
            Err(err) => refused.push(srx_proto::RoamPluginRowDto {
                name: fallback_name.to_owned(),
                title: fallback_name.to_owned(),
                description: "Refused plugin manifest.".to_owned(),
                version: None,
                source,
                path: disp,
                required: false,
                enabled: false,
                verdict: srx_proto::RoamPluginVerdict::Refused,
                requires: Vec::new(),
                warnings: Vec::new(),
                reason: Some(err.to_string()),
            }),
        }
    }

    fn scan_roam_plugin_dir(
        dir: &std::path::Path,
        source: srx_proto::RoamPluginSourceKind,
        policy: &srx_proto::RoamPluginDevicePolicyDto,
        candidates: &mut Vec<(
            srx_proto::RoamPluginSourceKind,
            String,
            srx_proto::RoamPluginManifestDto,
        )>,
        warnings_by_path: &mut std::collections::BTreeMap<String, Vec<String>>,
        refused: &mut Vec<srx_proto::RoamPluginRowDto>,
    ) {
        const MAX_ROAM_PLUGIN_SCAN_ENTRIES: usize = 256;
        if !Self::is_non_symlink_dir(dir) {
            return;
        }
        // Layout A: single plugin folder with plugin.json directly inside `dir`.
        if std::fs::symlink_metadata(dir.join("plugin.json")).is_ok() {
            let name = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "plugin".to_owned());
            Self::scan_single_roam_plugin_folder(
                dir,
                &name,
                source,
                policy,
                candidates,
                warnings_by_path,
                refused,
            );
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut children: Vec<std::path::PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| Self::is_non_symlink_dir(p))
            .collect();
        children.sort();
        for path in children.into_iter().take(MAX_ROAM_PLUGIN_SCAN_ENTRIES) {
            let child_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "plugin".to_owned());
            // Layout B/E: direct child plugin directory.
            if std::fs::symlink_metadata(path.join("plugin.json")).is_ok() {
                Self::scan_single_roam_plugin_folder(
                    &path,
                    &child_name,
                    source,
                    policy,
                    candidates,
                    warnings_by_path,
                    refused,
                );
                continue;
            }
            // Layout C: two-level namespace directory (<scope>/<pkg>/plugin.json).
            let mut nested_found = false;
            if let Ok(sub_entries) = std::fs::read_dir(&path) {
                let mut subs: Vec<std::path::PathBuf> = sub_entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| Self::is_non_symlink_dir(p))
                    .collect();
                subs.sort();
                for sub in subs.into_iter().take(MAX_ROAM_PLUGIN_SCAN_ENTRIES) {
                    if std::fs::symlink_metadata(sub.join("plugin.json")).is_ok() {
                        nested_found = true;
                        let sub_name = sub
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "plugin".to_owned());
                        Self::scan_single_roam_plugin_folder(
                            &sub,
                            &format!("{child_name}/{sub_name}"),
                            source,
                            policy,
                            candidates,
                            warnings_by_path,
                            refused,
                        );
                    }
                }
            }
            if !nested_found {
                Self::scan_single_roam_plugin_folder(
                    &path,
                    &child_name,
                    source,
                    policy,
                    candidates,
                    warnings_by_path,
                    refused,
                );
            }
        }
    }

    pub fn handle_roam_plugin_list(&self) -> Result<srx_proto::RoamPluginListResp, DaemonError> {
        let ts = now_ns();
        self.ensure_global_roam_place(ts)?;
        let overrides = self
            .lock_roam_kernel()?
            .get_roam_plugin_overrides()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let policy = self.load_roam_plugin_device_policy();
        let mut plugins = Vec::with_capacity(srx_proto::BUILTIN_ROAM_PLUGINS.len());
        for spec in &srx_proto::BUILTIN_ROAM_PLUGINS {
            let policy_required = policy.required_plugins.iter().any(|r| r == spec.name);
            let policy_denied = !spec.required
                && !policy_required
                && policy.denied_plugins.iter().any(|d| d == spec.name);
            let required = spec.required || policy_required;
            let (enabled, verdict, reason) = if policy_denied {
                (
                    false,
                    srx_proto::RoamPluginVerdict::Refused,
                    Some("denied by device policy".to_owned()),
                )
            } else if required {
                (true, srx_proto::RoamPluginVerdict::Active, None)
            } else {
                let on = overrides.get(spec.name).copied().unwrap_or(true);
                (
                    on,
                    if on {
                        srx_proto::RoamPluginVerdict::Active
                    } else {
                        srx_proto::RoamPluginVerdict::Off
                    },
                    None,
                )
            };
            plugins.push(srx_proto::RoamPluginRowDto {
                name: spec.name.to_owned(),
                title: spec.title.to_owned(),
                description: spec.description.to_owned(),
                version: None,
                source: srx_proto::RoamPluginSourceKind::Builtin,
                path: format!("builtin://{}", spec.name),
                required,
                enabled,
                verdict,
                requires: Vec::new(),
                warnings: Vec::new(),
                reason,
            });
        }
        let mut candidates = Vec::new();
        let mut warnings_by_path = std::collections::BTreeMap::new();
        let mut refused = Vec::new();
        for src in policy.allow_sources.iter().take(16) {
            let trimmed = src.trim();
            if trimmed.is_empty()
                || trimmed.contains("..")
                || trimmed.chars().any(srx_proto::is_invisible_or_control)
            {
                continue;
            }
            let src_path = std::path::Path::new(trimmed);
            if src_path.is_absolute() && Self::is_non_symlink_dir(src_path) {
                Self::scan_roam_plugin_dir(
                    src_path,
                    srx_proto::RoamPluginSourceKind::DevicePolicy,
                    &policy,
                    &mut candidates,
                    &mut warnings_by_path,
                    &mut refused,
                );
            }
        }
        let owner_dir = self.config.state_dir.join("owner-plugins");
        if Self::is_non_symlink_dir(&owner_dir) {
            Self::scan_roam_plugin_dir(
                &owner_dir,
                srx_proto::RoamPluginSourceKind::OwnerSource,
                &policy,
                &mut candidates,
                &mut warnings_by_path,
                &mut refused,
            );
        }
        if policy.own_folder {
            Self::scan_roam_plugin_dir(
                &self.config.state_dir.join("plugins"),
                srx_proto::RoamPluginSourceKind::InstanceFolder,
                &policy,
                &mut candidates,
                &mut warnings_by_path,
                &mut refused,
            );
        }
        Self::scan_roam_plugin_dir(
            &self.config.state_dir.join("shared-plugins"),
            srx_proto::RoamPluginSourceKind::SharedFolder,
            &policy,
            &mut candidates,
            &mut warnings_by_path,
            &mut refused,
        );
        for mut row in srx_policy::resolve_roam_plugin_discovery(&candidates) {
            if let Some(warns) = warnings_by_path.get(&row.path) {
                row.warnings = warns.clone();
            }
            let policy_required = policy.required_plugins.iter().any(|r| r == &row.name);
            if policy_required {
                row.required = true;
            }
            if row.verdict != srx_proto::RoamPluginVerdict::Shadowed
                && row.verdict != srx_proto::RoamPluginVerdict::Refused
            {
                if row.required {
                    row.enabled = true;
                    row.verdict = srx_proto::RoamPluginVerdict::Active;
                } else if let Some(&ov) = overrides.get(&row.name) {
                    row.enabled = ov;
                    row.verdict = if ov {
                        srx_proto::RoamPluginVerdict::Active
                    } else {
                        srx_proto::RoamPluginVerdict::Off
                    };
                }
            }
            plugins.push(row);
        }
        plugins.extend(refused);
        srx_policy::enforce_roam_plugin_dependencies(&mut plugins);
        let active_count = plugins
            .iter()
            .filter(|p| p.verdict == srx_proto::RoamPluginVerdict::Active)
            .count();
        let off_count = plugins
            .iter()
            .filter(|p| p.verdict == srx_proto::RoamPluginVerdict::Off)
            .count();
        let shadowed_count = plugins
            .iter()
            .filter(|p| p.verdict == srx_proto::RoamPluginVerdict::Shadowed)
            .count();
        let refused_count = plugins
            .iter()
            .filter(|p| {
                matches!(
                    p.verdict,
                    srx_proto::RoamPluginVerdict::Refused
                        | srx_proto::RoamPluginVerdict::RefusedStillRunning
                )
            })
            .count();
        Ok(srx_proto::RoamPluginListResp {
            plugins,
            active_count,
            off_count,
            shadowed_count,
            refused_count,
        })
    }

    pub fn handle_roam_plugin_toggle(
        &self,
        req: &srx_proto::RoamPluginToggleReq,
    ) -> Result<srx_proto::RoamPluginToggleResp, DaemonError> {
        if req.is_tv_kiosk {
            return Err(DaemonError::BadRequest(
                "TV kiosk read-only surface cannot toggle plugins".to_owned(),
            ));
        }
        srx_policy::validate_roam_plugin_name(&req.name, true)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        let list = self.handle_roam_plugin_list()?;
        let Some(target) = list
            .plugins
            .iter()
            .find(|p| p.name == req.name && p.verdict != srx_proto::RoamPluginVerdict::Shadowed)
            .or_else(|| list.plugins.iter().find(|p| p.name == req.name))
        else {
            return Err(DaemonError::BadRequest(format!(
                "Unknown Roam plugin '{}'",
                req.name
            )));
        };
        if matches!(
            target.verdict,
            srx_proto::RoamPluginVerdict::Refused
                | srx_proto::RoamPluginVerdict::RefusedStillRunning
                | srx_proto::RoamPluginVerdict::Shadowed
        ) {
            let detail = target
                .reason
                .as_deref()
                .unwrap_or("policy or manifest verdict");
            return Err(DaemonError::BadRequest(format!(
                "Roam plugin '{}' cannot be toggled while {:?} ({detail})",
                req.name, target.verdict
            )));
        }
        if target.required && !req.enabled {
            return Err(DaemonError::BadRequest(format!(
                "Required Roam plugin '{}' cannot be disabled",
                req.name
            )));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut queue = std::collections::VecDeque::new();
        seen.insert(req.name.clone());
        queue.push_back(req.name.clone());
        let mut affected_set = std::collections::BTreeSet::new();
        while let Some(cur) = queue.pop_front() {
            for p in &list.plugins {
                if p.requires.iter().any(|d| d == &cur) && seen.insert(p.name.clone()) {
                    affected_set.insert(p.name.clone());
                    queue.push_back(p.name.clone());
                }
            }
        }
        let affected_dependents: Vec<String> = affected_set.into_iter().collect();
        let ts = now_ns();
        self.ensure_global_roam_place(ts)?;
        self.lock_roam_kernel()?
            .set_roam_plugin_override(&req.name, req.enabled, ts)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        self.publish_daemon_event(
            "roam.plugin",
            serde_json::json!({ "name": req.name, "enabled": req.enabled }).to_string(),
        );
        Ok(srx_proto::RoamPluginToggleResp {
            name: req.name.clone(),
            enabled: req.enabled,
            affected_dependents,
        })
    }

    pub fn handle_roam_plugin_apply(&self) -> Result<srx_proto::RoamPluginApplyResp, DaemonError> {
        let list = self.handle_roam_plugin_list()?;
        let errors: Vec<String> = list
            .plugins
            .iter()
            .filter(|p| {
                matches!(
                    p.verdict,
                    srx_proto::RoamPluginVerdict::Refused
                        | srx_proto::RoamPluginVerdict::RefusedStillRunning
                )
            })
            .map(|p| format!("{}: {}", p.name, p.reason.as_deref().unwrap_or("refused")))
            .collect();
        self.publish_daemon_event(
            "roam.plugin.apply",
            serde_json::json!({ "active": list.active_count, "refused": list.refused_count })
                .to_string(),
        );
        Ok(srx_proto::RoamPluginApplyResp {
            reloaded: true,
            active_count: list.active_count,
            off_count: list.off_count,
            shadowed_count: list.shadowed_count,
            refused_count: list.refused_count,
            errors,
        })
    }

    fn extract_markdown_headings_and_section(
        markdown: &str,
        section: Option<&str>,
        outline: bool,
    ) -> (Vec<String>, String) {
        let mut headings = Vec::new();
        for line in markdown.lines() {
            let trimmed = line.trim_end();
            let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
            if (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
                headings.push(trimmed.to_owned());
            }
        }
        if outline {
            let body = headings.join("\n");
            return (headings, body);
        }
        if let Some(target) = section.map(str::trim).filter(|s| !s.is_empty()) {
            let target_lc = target.to_ascii_lowercase();
            let mut active_level: Option<usize> = None;
            let mut out = Vec::new();
            for line in markdown.lines() {
                let hashes = line.bytes().take_while(|&b| b == b'#').count();
                let is_heading =
                    (1..=6).contains(&hashes) && line.as_bytes().get(hashes) == Some(&b' ');
                if is_heading {
                    let heading_text = line[hashes..].trim().to_ascii_lowercase();
                    if let Some(lvl) = active_level {
                        if hashes <= lvl {
                            break;
                        }
                    } else if heading_text == target_lc {
                        active_level = Some(hashes);
                    }
                }
                if active_level.is_some() {
                    out.push(line);
                }
            }
            return (headings, out.join("\n"));
        }
        (headings, markdown.to_owned())
    }

    fn builtin_roam_guide(doc_id: &str) -> Option<(&'static str, &'static str, &'static str)> {
        match doc_id {
            "roam.plugins" | "plugins" => Some((
                "roam.plugins",
                "Sharbh Roam Plugins",
                "# Sharbh Roam Plugins\n\n\
## Overview\n\n\
Sharbh ships 44 built-in Roam plugins. Six plugins are required and stay active: `srx.auth`, `srx.things`, `srx.sessions`, `srx.harness`, `srx.control`, and `srx.chrome`. Local plugins are validated declaratively without running arbitrary JavaScript or shell install hooks.\n\n\
## Discovery & Precedence\n\n\
The daemon scans sources in precedence order from lowest to highest: Builtin, DevicePolicy, OwnerSource, InstanceFolder, and SharedFolder. Higher sources shadow lower entries with the same name. Duplicate entries in the same source are refused.\n\n\
## Manifest & Policy\n\n\
Each local plugin supplies a `plugin.json` manifest up to 16 KiB. Names, versions, titles, and descriptions must stay within schema bounds. Missing dependencies, disabled dependencies, and dependency cycles are refused.\n\n\
## Extension Points\n\n\
Plugins attach to 12 declarative zero-JS UI extension slots across Desktop, Web, Mobile, TUI, and CLI. All web views render strict-CSP HTML without `<script>` or inline styles.\n\n\
## CLI & Workflows\n\n\
Run `srx roam plugin list`, `srx roam plugin info --name <id>`, `srx roam plugin on --name <id>`, `srx roam plugin off --name <id>`, `srx roam plugin apply`, `srx roam plugin new --name <id>`, and `srx roam plugin validate --dir <path>`.",
            )),
            "roam.apps" | "apps" => Some((
                "roam.apps",
                "Sharbh Roam Apps & Surfaces",
                "# Sharbh Roam Apps & Surfaces\n\n\
## Overview\n\n\
Roam surfaces run across Desktop GPUI, zero-JS Web, native iOS and Android, SSH TUI, CLI, and read-only TV kiosk.\n\n\
## App Precedence\n\n\
App selection follows strict order: explicit `?view=`, explicit `?app=`, deepest Place `opens_with`, then default home app. Apps cannot combine `custom_chrome` and `extend_into_title_bar`.\n\n\
## Zero-JS & Sandbox Boundaries\n\n\
Web and site views emit zero JavaScript, zero inline styles, zero cookies, and zero Web Storage. TV kiosk surfaces reject all mutations fail-closed.",
            )),
            "roam.places" | "places" => Some((
                "roam.places",
                "Sharbh Roam Places & Things",
                "# Sharbh Roam Places & Things\n\n\
## Overview\n\n\
Places form a hierarchy rooted at `global`. Things attach documents, canvases, widgets, instructions, and policies to a Place.\n\n\
## Inheritance & Isolation\n\n\
Child Places inherit Things top-down unless `inherit_things` is false. `OverrideHere` replaces an inherited entry and `DisableHere` suppresses it.\n\n\
## Roles & Invites\n\n\
Roles progress from Viewer to Participant, Editor, and Admin. Invite links never grant Admin directly; Admin elevation requires an explicit human approval receipt.",
            )),
            _ => None,
        }
    }

    pub fn handle_roam_docs_read(
        &self,
        req: &srx_proto::RoamDocsReq,
    ) -> Result<srx_proto::RoamDocsResp, DaemonError> {
        if let Some(doc_id) = req.doc.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && let Some((_id, _title, md)) = Self::builtin_roam_guide(doc_id)
        {
            let (headings, body) = Self::extract_markdown_headings_and_section(
                md,
                req.section.as_deref(),
                req.outline,
            );
            return Ok(srx_proto::RoamDocsResp {
                docs: Vec::new(),
                headings,
                body,
            });
        }
        let list = self.handle_roam_plugin_list()?;
        if let Some(doc_id) = req.doc.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let mut parts = doc_id.splitn(2, ':');
            let plugin_name = parts.next().unwrap_or(doc_id);
            let subdoc = parts.next();
            let found = list
                .plugins
                .iter()
                .find(|p| {
                    p.name == plugin_name && p.verdict == srx_proto::RoamPluginVerdict::Active
                })
                .or_else(|| {
                    list.plugins.iter().find(|p| {
                        p.name == plugin_name
                            && !matches!(
                                p.verdict,
                                srx_proto::RoamPluginVerdict::Refused
                                    | srx_proto::RoamPluginVerdict::RefusedStillRunning
                            )
                    })
                })
                .or_else(|| list.plugins.iter().find(|p| p.name == plugin_name));
            if let Some(p) = found {
                let raw_md = if !p.path.starts_with("builtin://")
                    && !matches!(
                        p.verdict,
                        srx_proto::RoamPluginVerdict::Refused
                            | srx_proto::RoamPluginVerdict::RefusedStillRunning
                    ) {
                    let plugin_root = std::path::PathBuf::from(&p.path);
                    if !Self::is_non_symlink_dir(&plugin_root) {
                        return Err(DaemonError::BadRequest(
                            "Symlinked plugin directory refused".to_owned(),
                        ));
                    }
                    let candidate = if let Some(sub) = subdoc {
                        if !Self::is_valid_roam_subdoc_name(sub) {
                            return Err(DaemonError::BadRequest("Invalid subdoc name".to_owned()));
                        }
                        let docs_dir = plugin_root.join("docs");
                        match std::fs::symlink_metadata(&docs_dir) {
                            Ok(meta)
                                if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
                            Ok(_) => {
                                return Err(DaemonError::BadRequest(
                                    "Symlinked docs directory refused".to_owned(),
                                ));
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                return Err(DaemonError::BadRequest(format!(
                                    "Unknown Roam doc '{doc_id}'"
                                )));
                            }
                            Err(e) => return Err(DaemonError::Store(e.to_string())),
                        }
                        docs_dir.join(format!("{sub}.md"))
                    } else {
                        plugin_root.join("README.md")
                    };
                    match Self::read_roam_regular_file_bounded(
                        &candidate,
                        srx_proto::MAX_ROAM_INLINE_BYTES,
                    ) {
                        Ok(Some(bytes)) => Some(String::from_utf8_lossy(&bytes).into_owned()),
                        Ok(None) if subdoc.is_some() => {
                            return Err(DaemonError::BadRequest(format!(
                                "Unknown Roam doc '{doc_id}'"
                            )));
                        }
                        Ok(None) => None,
                        Err(err) => {
                            return Err(DaemonError::BadRequest(format!(
                                "Documentation file refused: {err}"
                            )));
                        }
                    }
                } else if subdoc.is_some() {
                    return Err(DaemonError::BadRequest(format!(
                        "Unknown Roam doc '{doc_id}'"
                    )));
                } else {
                    None
                };
                let markdown = raw_md.unwrap_or_else(|| {
                    let reqs = if p.requires.is_empty() {
                        "none".to_owned()
                    } else {
                        p.requires.join(", ")
                    };
                    let reason = p.reason.as_deref().unwrap_or("none");
                    format!(
                        "# {}\n\n{}\n\n## Overview\n\nPlugin: `{}`\nSource: {:?}\nRequired: {}\n\n## State & Policy\n\nState: {:?}\nRequires: {}\nReason: {}\n\n## Workflows\n\nUse `srx roam plugin info --name {}` or toggle in Desktop, Web, or Mobile.",
                        p.title,
                        p.description,
                        p.name,
                        p.source,
                        p.required,
                        p.verdict,
                        reqs,
                        reason,
                        p.name
                    )
                });
                let (headings, body) = Self::extract_markdown_headings_and_section(
                    &markdown,
                    req.section.as_deref(),
                    req.outline,
                );
                return Ok(srx_proto::RoamDocsResp {
                    docs: Vec::new(),
                    headings,
                    body,
                });
            }
            return Err(DaemonError::BadRequest(format!(
                "Unknown Roam doc '{doc_id}'"
            )));
        }
        let mut docs = Vec::with_capacity(list.plugins.len() + 3);
        for (id, title, desc) in [
            (
                "roam.plugins",
                "Sharbh Roam Plugins",
                "Discovery precedence, manifest bounds, extension slots, and CLI workflows.",
            ),
            (
                "roam.apps",
                "Sharbh Roam Apps & Surfaces",
                "App precedence rules and zero-JS/sandbox boundaries.",
            ),
            (
                "roam.places",
                "Sharbh Roam Places & Things",
                "Place hierarchy, inheritance isolation, roles, and invites.",
            ),
        ] {
            docs.push(srx_proto::RoamDocSummaryDto {
                id: id.to_owned(),
                title: title.to_owned(),
                description: desc.to_owned(),
                state: "Guide".to_owned(),
            });
        }
        for p in list.plugins {
            let state = format!("{:?}", p.verdict);
            docs.push(srx_proto::RoamDocSummaryDto {
                id: p.name.clone(),
                title: p.title.clone(),
                description: p.description.clone(),
                state: state.clone(),
            });
            if !p.path.starts_with("builtin://")
                && !matches!(
                    p.verdict,
                    srx_proto::RoamPluginVerdict::Refused
                        | srx_proto::RoamPluginVerdict::RefusedStillRunning
                )
            {
                let docs_dir = std::path::Path::new(&p.path).join("docs");
                if Self::is_non_symlink_dir(&docs_dir)
                    && let Ok(entries) = std::fs::read_dir(&docs_dir)
                {
                    let mut md_files: Vec<(String, std::path::PathBuf)> = entries
                        .flatten()
                        .filter_map(|e| {
                            let path = e.path();
                            let name = path.file_name()?.to_str()?;
                            let stem = name.strip_suffix(".md")?;
                            if !Self::is_valid_roam_subdoc_name(stem) {
                                return None;
                            }
                            let meta = std::fs::symlink_metadata(&path).ok()?;
                            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                                return None;
                            }
                            Some((stem.to_owned(), path))
                        })
                        .collect();
                    md_files.sort_by(|a, b| a.0.cmp(&b.0));
                    for (stem, _) in md_files.into_iter().take(16) {
                        docs.push(srx_proto::RoamDocSummaryDto {
                            id: format!("{}:{stem}", p.name),
                            title: format!("{} · {stem}", p.title),
                            description: format!("Subdoc docs/{stem}.md"),
                            state: state.clone(),
                        });
                    }
                }
            }
        }
        Ok(srx_proto::RoamDocsResp {
            docs,
            headings: Vec::new(),
            body: String::new(),
        })
    }

    pub fn handle_roam_place_move(
        &self,
        req: &srx_proto::RoamPlaceMoveReq,
    ) -> Result<srx_proto::RoamPlaceMoveResp, DaemonError> {
        if req.is_tv_kiosk {
            return Err(DaemonError::BadRequest(
                "TV kiosk read-only surface cannot move places".to_owned(),
            ));
        }
        let place_id = req.place_id.trim();
        let target_parent_id = req.target_parent_id.trim();
        if place_id.is_empty() || target_parent_id.is_empty() {
            return Err(DaemonError::BadRequest(
                "place_id and target_parent_id must be non-empty".to_owned(),
            ));
        }
        let ts = now_ns();
        let resp = self
            .lock_roam_kernel()?
            .move_roam_place(place_id, target_parent_id, req.dry_run, ts)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        if resp.moved {
            self.publish_daemon_event(
                "roam.place",
                serde_json::json!({ "place_id": resp.place_id, "action": "move" }).to_string(),
            );
        }
        Ok(resp)
    }

    pub fn handle_roam_place_archive(
        &self,
        req: &srx_proto::RoamPlaceArchiveReq,
    ) -> Result<srx_proto::RoamPlaceArchiveResp, DaemonError> {
        if req.is_tv_kiosk {
            return Err(DaemonError::BadRequest(
                "TV kiosk read-only surface cannot archive places".to_owned(),
            ));
        }
        let place_id = req.place_id.trim();
        if place_id.is_empty() {
            return Err(DaemonError::BadRequest(
                "place_id must be non-empty".to_owned(),
            ));
        }
        let ts = now_ns();
        let affected_places = self
            .lock_roam_kernel()?
            .archive_roam_place_subtree(place_id, req.restore, ts)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        self.publish_daemon_event(
            "roam.place",
            serde_json::json!({
                "place_id": place_id,
                "action": if req.restore { "restore" } else { "archive" },
                "affected": affected_places,
            })
            .to_string(),
        );
        Ok(srx_proto::RoamPlaceArchiveResp {
            place_id: place_id.to_owned(),
            archived: !req.restore,
            affected_places,
        })
    }
}

#[cfg(test)]
mod roam_daemon_tests {
    use super::*;
    use crate::DaemonConfig;

    fn temp_runtime(
        tag: &str,
    ) -> Result<(DaemonRuntime, std::path::PathBuf), Box<dyn std::error::Error>> {
        let base =
            std::env::temp_dir().join(format!("srxd-roam-{tag}-{}", Uuid::now_v7().simple()));
        let state = base.join("state");
        let ws = base.join("ws");
        std::fs::create_dir_all(&state)?;
        std::fs::create_dir_all(&ws)?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state, ws))?;
        Ok((rt, base))
    }

    #[test]
    fn place_list_seeds_global_place_automatically() -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("seed")?;
        let resp = rt.handle_roam_place_list(&RoamPlaceListReq {
            include_archived: false,
            include_config_things: false,
            limit: 0,
        })?;
        assert!(
            resp.places
                .iter()
                .any(|p| p.place_id == "global" && p.kind == RoamPlaceKind::Global)
        );
        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn role_set_and_invites_enforce_admin_receipt_and_tv_kiosk_denial()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("rbac")?;
        let _ = rt.handle_roam_place_list(&RoamPlaceListReq {
            include_archived: false,
            include_config_things: false,
            limit: 0,
        })?;

        // Admin without receipt must fail closed.
        let err = rt.handle_roam_role_set(&RoamRoleSetReq {
            place_id: "global".to_owned(),
            principal_id: "agent-1".to_owned(),
            principal_kind: "agent".to_owned(),
            role: RoamRole::Admin,
            ..RoamRoleSetReq::default()
        });
        assert!(err.is_err());

        // TV kiosk mutation must fail closed.
        let err_tv = rt.handle_roam_role_set(&RoamRoleSetReq {
            place_id: "global".to_owned(),
            principal_id: "u-1".to_owned(),
            principal_kind: "user".to_owned(),
            role: RoamRole::Viewer,
            is_tv_kiosk: true,
            ..RoamRoleSetReq::default()
        });
        assert!(err_tv.is_err());

        // Invite cannot grant Admin directly or be created from TV kiosk.
        assert!(
            rt.handle_roam_invite_create(&RoamInviteCreateReq {
                scope_place_id: "global".to_owned(),
                scope_thing_id: None,
                role: RoamRole::Admin,
                max_uses: 1,
                ttl_secs: 3600,
                is_tv_kiosk: false,
            })
            .is_err()
        );
        assert!(
            rt.handle_roam_invite_create(&RoamInviteCreateReq {
                scope_place_id: "global".to_owned(),
                scope_thing_id: None,
                role: RoamRole::Viewer,
                max_uses: 1,
                ttl_secs: 3600,
                is_tv_kiosk: true,
            })
            .is_err()
        );

        let inv = rt.handle_roam_invite_create(&RoamInviteCreateReq {
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Participant,
            max_uses: 2,
            ttl_secs: 3600,
            is_tv_kiosk: false,
        })?;
        let listed = rt.handle_roam_invite_list()?;
        assert!(listed.invites.iter().any(|i| i.invite_id == inv.invite_id));
        let revoked = rt.handle_roam_invite_revoke(&RoamInviteRevokeReq {
            invite_id: inv.invite_id.clone(),
            is_tv_kiosk: false,
        })?;
        assert!(revoked);
        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn handoff_scrubs_secrets_and_enforces_100k_char_cap() -> Result<(), Box<dyn std::error::Error>>
    {
        let (rt, base) = temp_runtime("handoff")?;
        let resp = rt.handle_roam_handoff_reset(&RoamHandoffResetReq {
            session_id: "sess-1".to_owned(),
            summary: "token ghp_1234567890abcdefghijklmnopqrstuvwx99".to_owned(),
            is_tv_kiosk: false,
        })?;
        assert!(resp.prior_messages_preserved);
        assert!(resp.secrets_redacted);

        let oversized = "a".repeat(100_001);
        assert!(
            rt.handle_roam_handoff_reset(&RoamHandoffResetReq {
                session_id: "sess-1".to_owned(),
                summary: oversized,
                is_tv_kiosk: false,
            })
            .is_err()
        );
        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn plugins_docs_move_and_archive_handlers_enforce_invariants()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("plugins")?;
        let list = rt.handle_roam_plugin_list()?;
        assert_eq!(list.plugins.len(), 44);
        assert_eq!(list.active_count, 44);

        // Required plugin cannot be disabled; TV kiosk cannot toggle.
        assert!(
            rt.handle_roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
                name: "srx.auth".to_owned(),
                enabled: false,
                is_tv_kiosk: false,
            })
            .is_err()
        );
        assert!(
            rt.handle_roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
                name: "srx.canvas".to_owned(),
                enabled: false,
                is_tv_kiosk: true,
            })
            .is_err()
        );
        rt.handle_roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
            name: "srx.canvas".to_owned(),
            enabled: false,
            is_tv_kiosk: false,
        })?;
        let after = rt.handle_roam_plugin_apply()?;
        assert_eq!(after.off_count, 1);

        let docs = rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
            doc: Some("srx.canvas".to_owned()),
            outline: true,
            section: None,
        })?;
        assert_eq!(docs.headings.len(), 4);

        rt.handle_roam_place_upsert(&RoamPlaceDto {
            place_id: "p1".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: RoamPlaceKind::Project,
            title: "P1".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 1,
        })?;
        rt.handle_roam_place_upsert(&RoamPlaceDto {
            place_id: "p2".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: RoamPlaceKind::Project,
            title: "P2".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 1,
        })?;
        let mv = rt.handle_roam_place_move(&srx_proto::RoamPlaceMoveReq {
            place_id: "p1".to_owned(),
            target_parent_id: "p2".to_owned(),
            dry_run: false,
            is_tv_kiosk: false,
        })?;
        assert!(mv.moved);
        let arch = rt.handle_roam_place_archive(&srx_proto::RoamPlaceArchiveReq {
            place_id: "p2".to_owned(),
            restore: false,
            is_tv_kiosk: false,
        })?;
        assert_eq!(arch.affected_places, 2);
        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn plugin_layouts_policy_shadowing_and_markdown_docs() -> Result<(), Box<dyn std::error::Error>>
    {
        let (rt, base) = temp_runtime("layouts")?;
        let state = base.join("state");

        // Layout C inside InstanceFolder (`plugins/@acme/hello`) with an unknown field warning + README.md.
        let inst_hello = state.join("plugins/@acme/hello");
        std::fs::create_dir_all(&inst_hello)?;
        std::fs::write(
            inst_hello.join("plugin.json"),
            r#"{"name":"acme.hello","version":"1.0.0","title":"Hello","description":"Instance copy.","extra_field":true}"#,
        )?;
        std::fs::write(
            inst_hello.join("README.md"),
            "# Hello Plugin\n\nIntro.\n\n## Usage\nRun it cleanly.\n\n## Notes\nDone.\n",
        )?;

        // Lower-priority SharedFolder copy that must be shadowed by InstanceFolder.
        let shared_hello = state.join("shared-plugins/hello");
        std::fs::create_dir_all(&shared_hello)?;
        std::fs::write(
            shared_hello.join("plugin.json"),
            r#"{"name":"acme.hello","version":"0.9.0","title":"Hello Old","description":"Shared copy."}"#,
        )?;

        // Duplicate name in same root (`shared-plugins/dup-a` and `shared-plugins/dup-b`) must fail closed.
        for sub in ["dup-a", "dup-b"] {
            let dir = state.join("shared-plugins").join(sub);
            std::fs::create_dir_all(&dir)?;
            std::fs::write(
                dir.join("plugin.json"),
                r#"{"name":"acme.dup","version":"1.0.0","title":"Dup","description":"Duplicate."}"#,
            )?;
        }

        // Device policy denies `srx.canvas` and requires `acme.hello`.
        std::fs::write(
            state.join("device-policy.json"),
            r#"{"own_folder":true,"allow_sources":[],"required_plugins":["acme.hello"],"denied_plugins":["srx.canvas"]}"#,
        )?;

        let list = rt.handle_roam_plugin_list()?;
        let hello_active = list
            .plugins
            .iter()
            .find(|p| p.name == "acme.hello" && p.verdict == srx_proto::RoamPluginVerdict::Active)
            .ok_or("active acme.hello")?;
        assert!(
            hello_active.required,
            "policy required_plugins must mark required"
        );
        assert!(
            !hello_active.warnings.is_empty(),
            "unknown field warning preserved"
        );
        assert!(list.plugins.iter().any(|p| {
            p.name == "acme.hello"
                && p.source == srx_proto::RoamPluginSourceKind::SharedFolder
                && p.verdict == srx_proto::RoamPluginVerdict::Shadowed
        }));
        assert!(list.plugins.iter().any(|p| {
            p.name == "srx.canvas" && p.verdict == srx_proto::RoamPluginVerdict::Refused
        }));
        assert!(list.plugins.iter().any(|p| {
            p.name == "acme.dup" && p.verdict == srx_proto::RoamPluginVerdict::Refused
        }));

        // Real README.md outline and section extraction.
        let outline = rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
            doc: Some("acme.hello".to_owned()),
            outline: true,
            section: None,
        })?;
        assert_eq!(
            outline.headings,
            vec!["# Hello Plugin", "## Usage", "## Notes"]
        );
        let sec = rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
            doc: Some("acme.hello".to_owned()),
            outline: false,
            section: Some("Usage".to_owned()),
        })?;
        assert!(sec.body.contains("Run it cleanly."));
        assert!(!sec.body.contains("Done."));

        // own_folder: false hides InstanceFolder plugins.
        std::fs::write(
            state.join("device-policy.json"),
            r#"{"own_folder":false,"allow_sources":[],"required_plugins":[],"denied_plugins":[]}"#,
        )?;
        let list2 = rt.handle_roam_plugin_list()?;
        assert!(!list2.plugins.iter().any(|p| {
            p.name == "acme.hello" && p.source == srx_proto::RoamPluginSourceKind::InstanceFolder
        }));

        // Layout A: single plugin directly inside state_dir/plugins/plugin.json.
        let _ = std::fs::remove_dir_all(state.join("plugins"));
        std::fs::create_dir_all(state.join("plugins"))?;
        std::fs::write(
            state.join("plugins/plugin.json"),
            r#"{"name":"acme.solo","version":"1.0.0","title":"Solo","description":"Layout A."}"#,
        )?;
        std::fs::write(
            state.join("device-policy.json"),
            r#"{"own_folder":true,"allow_sources":[],"required_plugins":[],"denied_plugins":[]}"#,
        )?;
        let list3 = rt.handle_roam_plugin_list()?;
        assert!(list3.plugins.iter().any(|p| {
            p.name == "acme.solo" && p.verdict == srx_proto::RoamPluginVerdict::Active
        }));

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn inbox_submitted_onboarding_reset_canvas_add_and_place_guards()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("bugfixes")?;
        let ts = now_ns();
        rt.ensure_global_roam_place(ts)?;

        // Place upsert rejects self-parenting and global with a parent.
        assert!(
            rt.handle_roam_place_upsert(&RoamPlaceDto {
                place_id: "global".to_owned(),
                parent_id: Some("other".to_owned()),
                kind: RoamPlaceKind::Global,
                title: "Global".to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: true,
                archived: false,
                updated_ns: ts,
            })
            .is_err()
        );
        assert!(
            rt.handle_roam_place_upsert(&RoamPlaceDto {
                place_id: "self-p".to_owned(),
                parent_id: Some("self-p".to_owned()),
                kind: RoamPlaceKind::Project,
                title: "Self".to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: false,
                archived: false,
                updated_ns: ts,
            })
            .is_err()
        );

        // Inbox respond accepts "submitted", refuses invalid decision and unknown id.
        rt.lock_roam_kernel()?.insert_roam_inbox_request(
            &RoamInboxItemDto {
                request_id: "req-ok".to_owned(),
                place_id: "global".to_owned(),
                session_id: "s-1".to_owned(),
                kind: RoamRequestKind::Question,
                title: "Ship?".to_owned(),
                detail_json: "{}".to_owned(),
                status: "pending".to_owned(),
                created_ns: ts,
                resolved_ns: None,
            },
            ts,
        )?;
        assert!(
            rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
                request_id: "req-ok".to_owned(),
                decision: "bogus".to_owned(),
                ..RoamInboxRespondReq::default()
            })
            .is_err()
        );
        let ok = rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
            request_id: "req-ok".to_owned(),
            decision: "submitted".to_owned(),
            ..RoamInboxRespondReq::default()
        })?;
        assert_eq!(ok.status, "submitted");
        assert!(
            rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
                request_id: "does-not-exist".to_owned(),
                decision: "declined".to_owned(),
                ..RoamInboxRespondReq::default()
            })
            .is_err()
        );

        // Inbox creation via decision = "create" + secret scrubbing + resolve.
        let created = rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
            decision: "create".to_owned(),
            title: Some("Deploy with ghp_1234567890abcdefghijklmnopqrstuvwx99".to_owned()),
            kind: Some(RoamRequestKind::Question),
            place_id: Some("global".to_owned()),
            ..RoamInboxRespondReq::default()
        })?;
        assert_eq!(created.status, "pending");
        assert!(!created.title.contains("ghp_1234567890"));
        let approved = rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
            request_id: created.request_id.clone(),
            decision: "submitted".to_owned(),
            ..RoamInboxRespondReq::default()
        })?;
        assert_eq!(approved.status, "submitted");

        // Invite redemption via handle_roam_role_set(invite_slug).
        let inv = rt.handle_roam_invite_create(&RoamInviteCreateReq {
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Participant,
            max_uses: 1,
            ttl_secs: 3600,
            is_tv_kiosk: false,
        })?;
        let redeemed = rt.handle_roam_role_set(&RoamRoleSetReq {
            principal_id: "alice".to_owned(),
            principal_kind: "User".to_owned(),
            invite_slug: Some(inv.slug.clone()),
            ..RoamRoleSetReq::default()
        })?;
        assert!(redeemed.accepted);
        assert_eq!(redeemed.role, RoamRole::Participant);
        assert!(
            rt.handle_roam_role_set(&RoamRoleSetReq {
                principal_id: "bob".to_owned(),
                invite_slug: Some(inv.slug),
                ..RoamRoleSetReq::default()
            })
            .is_err()
        );

        // Canvas accepts both "append" and "add" and rejects empty place_id.
        assert!(
            rt.handle_roam_canvas_op(&RoamCanvasOpReq {
                place_id: "".to_owned(),
                author_id: "op".to_owned(),
                action: "list".to_owned(),
                tool: srx_proto::RoamCanvasTool::Text,
                payload_json: String::new(),
                is_tv_kiosk: false,
            })
            .is_err()
        );
        let ops = rt.handle_roam_canvas_op(&RoamCanvasOpReq {
            place_id: "global".to_owned(),
            author_id: "op".to_owned(),
            action: "add".to_owned(),
            tool: srx_proto::RoamCanvasTool::Text,
            payload_json: r#"{"text":"hi"}"#.to_owned(),
            is_tv_kiosk: false,
        })?;
        assert_eq!(ops.len(), 1);
        let ops = rt.handle_roam_canvas_op(&RoamCanvasOpReq {
            place_id: "global".to_owned(),
            author_id: "op".to_owned(),
            action: "append".to_owned(),
            tool: srx_proto::RoamCanvasTool::Text,
            payload_json: r#"{"text":"two"}"#.to_owned(),
            is_tv_kiosk: false,
        })?;
        assert_eq!(ops.len(), 2);

        // Onboarding reset zeroes completed_mask cleanly.
        let _ = rt.handle_roam_onboarding_sync(&RoamOnboardingDto {
            profile_id: "default".to_owned(),
            completed_mask: 0b11,
            current_step: 2,
            ..RoamOnboardingDto::default()
        })?;
        let reset = rt.handle_roam_onboarding_sync(&RoamOnboardingDto {
            profile_id: "default".to_owned(),
            reset: true,
            ..RoamOnboardingDto::default()
        })?;
        assert_eq!(reset.completed_mask, 0);
        assert_eq!(reset.current_step, 0);

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn roam_plugin_policy_fails_closed_and_refuses_symlinks_and_oversized_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("plugin-harden")?;
        let state = rt.config.state_dir.clone();
        let plugins_dir = state.join("plugins");
        let hello_dir = plugins_dir.join("hello");
        std::fs::create_dir_all(&hello_dir)?;
        std::fs::write(
            hello_dir.join("plugin.json"),
            r#"{"name":"acme.hello","version":"1.0.0","title":"Hello","description":"Valid."}"#,
        )?;

        // Corrupt device-policy.json must fail closed (own_folder = false).
        std::fs::write(state.join("device-policy.json"), "{corrupt")?;
        let list_corrupt = rt.handle_roam_plugin_list()?;
        assert!(!list_corrupt.plugins.iter().any(|p| p.name == "acme.hello"));

        let _ = std::fs::remove_file(state.join("device-policy.json"));

        // Oversized plugin.json must be refused cleanly.
        let huge_dir = plugins_dir.join("huge");
        std::fs::create_dir_all(&huge_dir)?;
        std::fs::write(
            huge_dir.join("plugin.json"),
            vec![b' '; srx_proto::ROAM_MANIFEST_MAX_BYTES + 32],
        )?;
        let list_huge = rt.handle_roam_plugin_list()?;
        assert!(
            list_huge.plugins.iter().any(|p| {
                p.name == "huge" && p.verdict == srx_proto::RoamPluginVerdict::Refused
            })
        );

        // Invalid subdoc names rejected.
        for bad in [".hidden", "a\0b", "a\u{202E}b", "../x"] {
            assert!(
                rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
                    doc: Some(format!("acme.hello:{bad}")),
                    outline: false,
                    section: None,
                })
                .is_err(),
                "expected subdoc rejected: {bad:?}"
            );
        }

        #[cfg(unix)]
        {
            let outside = base.join("outside-plugin");
            std::fs::create_dir_all(&outside)?;
            std::fs::write(
                outside.join("plugin.json"),
                r#"{"name":"acme.escape","version":"1.0.0","title":"Escape","description":"Bad."}"#,
            )?;
            std::os::unix::fs::symlink(&outside, plugins_dir.join("escape"))?;
            let list_sym = rt.handle_roam_plugin_list()?;
            assert!(!list_sym.plugins.iter().any(|p| p.name == "acme.escape"));

            let docs_outside = base.join("outside-docs");
            std::fs::create_dir_all(&docs_outside)?;
            std::fs::write(docs_outside.join("guide.md"), "# Escaped")?;
            std::os::unix::fs::symlink(&docs_outside, hello_dir.join("docs"))?;
            assert!(
                rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
                    doc: Some("acme.hello:guide".to_owned()),
                    outline: false,
                    section: None,
                })
                .is_err()
            );
        }

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn plugin_dependency_enforcement_and_transitive_toggle_dependents()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("plugin-deps")?;
        let plugins_dir = rt.config.state_dir.join("plugins");
        let a_dir = plugins_dir.join("acme-a");
        let b_dir = plugins_dir.join("acme-b");
        let miss_dir = plugins_dir.join("acme-miss");
        std::fs::create_dir_all(&a_dir)?;
        std::fs::create_dir_all(&b_dir)?;
        std::fs::create_dir_all(&miss_dir)?;
        std::fs::write(
            a_dir.join("plugin.json"),
            r#"{"name":"acme.a","version":"1.0.0","title":"A","description":"Requires canvas.","requires":["srx.canvas"]}"#,
        )?;
        std::fs::write(
            b_dir.join("plugin.json"),
            r#"{"name":"acme.b","version":"1.0.0","title":"B","description":"Requires A.","requires":["acme.a"]}"#,
        )?;
        std::fs::write(
            miss_dir.join("plugin.json"),
            r#"{"name":"acme.miss","version":"1.0.0","title":"Miss","description":"Missing dep.","requires":["no.such.plugin"]}"#,
        )?;

        let list0 = rt.handle_roam_plugin_list()?;
        let find = |list: &srx_proto::RoamPluginListResp, n: &str| {
            list.plugins
                .iter()
                .find(|p| p.name == n)
                .cloned()
                .unwrap_or_else(|| panic!("missing plugin {n}"))
        };
        assert_eq!(
            find(&list0, "acme.a").verdict,
            srx_proto::RoamPluginVerdict::Active
        );
        assert_eq!(
            find(&list0, "acme.b").verdict,
            srx_proto::RoamPluginVerdict::Active
        );
        let miss = find(&list0, "acme.miss");
        assert_eq!(miss.verdict, srx_proto::RoamPluginVerdict::Refused);
        assert!(
            miss.reason
                .as_deref()
                .unwrap_or("")
                .contains("no.such.plugin")
        );

        let tog_off = rt.handle_roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
            name: "srx.canvas".to_owned(),
            enabled: false,
            is_tv_kiosk: false,
        })?;
        assert!(tog_off.affected_dependents.contains(&"acme.a".to_owned()));
        assert!(tog_off.affected_dependents.contains(&"acme.b".to_owned()));

        let list_off = rt.handle_roam_plugin_list()?;
        let a_off = find(&list_off, "acme.a");
        assert_eq!(a_off.verdict, srx_proto::RoamPluginVerdict::Refused);
        assert!(a_off.reason.as_deref().unwrap_or("").contains("srx.canvas"));
        assert_eq!(
            find(&list_off, "acme.b").verdict,
            srx_proto::RoamPluginVerdict::Refused
        );

        rt.handle_roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
            name: "srx.canvas".to_owned(),
            enabled: true,
            is_tv_kiosk: false,
        })?;
        let list_on = rt.handle_roam_plugin_list()?;
        assert_eq!(
            find(&list_on, "acme.a").verdict,
            srx_proto::RoamPluginVerdict::Active
        );
        assert_eq!(
            find(&list_on, "acme.b").verdict,
            srx_proto::RoamPluginVerdict::Active
        );

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn allow_sources_owner_plugins_and_subdoc_index_discovery()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("allow-sources-subdocs")?;
        let state = rt.config.state_dir.clone();

        let policy_src = base.join("policy-plugins");
        let pol_pkg = policy_src.join("acme-pol");
        std::fs::create_dir_all(&pol_pkg)?;
        std::fs::write(
            pol_pkg.join("plugin.json"),
            r#"{"name":"acme.pol","version":"1.0.0","title":"Pol","description":"Device policy plugin."}"#,
        )?;

        let owner_pkg = state.join("owner-plugins/acme-owner");
        std::fs::create_dir_all(owner_pkg.join("docs"))?;
        std::fs::write(
            owner_pkg.join("plugin.json"),
            r#"{"name":"acme.owner","version":"1.0.0","title":"Owner","description":"Owner plugin."}"#,
        )?;
        std::fs::write(
            owner_pkg.join("docs/guide.md"),
            "# Guide\n\n## Details\nOwner subdoc body.\n",
        )?;

        let policy_json = serde_json::json!({
            "own_folder": true,
            "allow_sources": [policy_src.display().to_string(), "relative/ignored", "/tmp/../bad"],
            "required_plugins": [],
            "denied_plugins": [],
        });
        std::fs::write(
            state.join("device-policy.json"),
            serde_json::to_vec(&policy_json)?,
        )?;

        let list = rt.handle_roam_plugin_list()?;
        assert!(list.plugins.iter().any(|p| {
            p.name == "acme.pol"
                && p.source == srx_proto::RoamPluginSourceKind::DevicePolicy
                && p.required
                && p.verdict == srx_proto::RoamPluginVerdict::Active
        }));
        assert!(list.plugins.iter().any(|p| {
            p.name == "acme.owner"
                && p.source == srx_proto::RoamPluginSourceKind::OwnerSource
                && p.verdict == srx_proto::RoamPluginVerdict::Active
        }));

        let idx = rt.handle_roam_docs_read(&srx_proto::RoamDocsReq::default())?;
        assert!(idx.docs.iter().any(|d| d.id == "acme.owner:guide"));
        let sub = rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
            doc: Some("acme.owner:guide".to_owned()),
            outline: false,
            section: None,
        })?;
        assert!(sub.body.contains("Owner subdoc body."));

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn presence_sync_supports_leave_ttl_and_read_mark_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("presence-leave-read-mark")?;
        let sid = format!("sess-{}", Uuid::now_v7().simple());

        let joined = rt.handle_roam_presence_sync(&RoamPresenceSyncReq {
            session_id: sid.clone(),
            member: Some(RoamPresenceDto {
                principal_id: "op-ttl".to_owned(),
                display_name: "OpTtl".to_owned(),
                is_agent: false,
                role: RoamRole::Participant,
                cursor_x: None,
                cursor_y: None,
                last_seen_ns: 0,
            }),
        })?;
        assert!(joined.members.iter().any(|m| m.principal_id == "op-ttl"));

        let left = rt.handle_roam_presence_sync(&RoamPresenceSyncReq {
            session_id: sid.clone(),
            member: Some(RoamPresenceDto {
                principal_id: "op-ttl".to_owned(),
                display_name: String::new(),
                is_agent: false,
                role: RoamRole::Participant,
                cursor_x: None,
                cursor_y: None,
                last_seen_ns: -1,
            }),
        })?;
        assert!(!left.members.iter().any(|m| m.principal_id == "op-ttl"));

        // Stale entries older than ROAM_PRESENCE_TTL_NS are pruned on sync.
        {
            let mut map = presence_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.entry(sid.clone()).or_default().push(RoamPresenceDto {
                principal_id: "stale-op".to_owned(),
                display_name: "StaleOp".to_owned(),
                is_agent: false,
                role: RoamRole::Viewer,
                cursor_x: None,
                cursor_y: None,
                last_seen_ns: now_ns().saturating_sub(ROAM_PRESENCE_TTL_NS + 1_000),
            });
        }
        let pruned = rt.handle_roam_presence_sync(&RoamPresenceSyncReq {
            session_id: sid.clone(),
            member: None,
        })?;
        assert!(!pruned.members.iter().any(|m| m.principal_id == "stale-op"));

        assert!(
            rt.handle_roam_read_mark(&RoamReadMarkReq {
                session_id: "  ".to_owned(),
                principal_id: "op-ttl".to_owned(),
                last_answered_ns: 42,
            })
            .is_err()
        );
        assert!(
            rt.handle_roam_read_mark(&RoamReadMarkReq {
                session_id: sid.clone(),
                principal_id: "".to_owned(),
                last_answered_ns: 42,
            })
            .is_err()
        );
        rt.handle_roam_read_mark(&RoamReadMarkReq {
            session_id: sid,
            principal_id: "op-ttl".to_owned(),
            last_answered_ns: 42,
        })?;

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn place_and_thing_upsert_scrub_secrets_and_reject_blank_thing_title()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("place-thing-scrub")?;
        let fake_tok = "ghp_1234567890abcdefghijklmnopqrstuvwx99";
        let place = rt.handle_roam_place_upsert(&RoamPlaceDto {
            place_id: "p-scrub".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: RoamPlaceKind::Project,
            title: format!("Lab {fake_tok}"),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 0,
        })?;
        assert!(!place.title.contains("ghp_1234567890"));

        assert!(
            rt.handle_roam_thing_upsert(&RoamThingDto {
                thing_id: "t-empty".to_owned(),
                place_id: "p-scrub".to_owned(),
                kind: srx_proto::RoamThingKind::Document,
                inherit_mode: srx_proto::RoamInheritMode::OverrideHere,
                title: "   ".to_owned(),
                payload_json: "{}".to_owned(),
                updated_ns: 0,
            })
            .is_err()
        );

        let thing = rt.handle_roam_thing_upsert(&RoamThingDto {
            thing_id: "t-scrub".to_owned(),
            place_id: "p-scrub".to_owned(),
            kind: srx_proto::RoamThingKind::Document,
            inherit_mode: srx_proto::RoamInheritMode::OverrideHere,
            title: format!("Note {fake_tok}"),
            payload_json: format!("{{\"body\":\"{fake_tok}\"}}"),
            updated_ns: 0,
        })?;
        assert!(!thing.title.contains("ghp_1234567890"));
        assert!(!thing.payload_json.contains("ghp_1234567890"));

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn canvas_and_presence_scrub_secrets() -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("canvas-presence-scrub")?;
        let fake_tok = "ghp_1234567890abcdefghijklmnopqrstuvwx99";
        let sid = format!("sess-scrub-{}", Uuid::now_v7().simple());
        let ops = rt.handle_roam_canvas_op(&RoamCanvasOpReq {
            place_id: "global".to_owned(),
            author_id: "op".to_owned(),
            action: "append".to_owned(),
            tool: srx_proto::RoamCanvasTool::Text,
            payload_json: format!("{{\"text\":\"note {fake_tok}\"}}"),
            is_tv_kiosk: false,
        })?;
        assert!(!ops.is_empty());
        assert!(
            ops.iter()
                .all(|o| !o.payload_json.contains("ghp_1234567890"))
        );

        let pres = rt.handle_roam_presence_sync(&RoamPresenceSyncReq {
            session_id: sid,
            member: Some(RoamPresenceDto {
                principal_id: "op-scrub".to_owned(),
                display_name: format!("User {fake_tok}"),
                is_agent: false,
                role: RoamRole::Participant,
                cursor_x: None,
                cursor_y: None,
                last_seen_ns: 0,
            }),
        })?;
        assert!(
            pres.members
                .iter()
                .all(|m| !m.display_name.contains("ghp_1234567890"))
        );

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn roam_docs_serves_builtin_guides_and_plugin_sections()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("roam-docs-guides")?;
        let index = rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
            doc: None,
            outline: false,
            section: None,
        })?;
        for guide_id in ["roam.plugins", "roam.apps", "roam.places"] {
            assert!(
                index.docs.iter().any(|d| d.id == guide_id),
                "missing guide {guide_id}"
            );
        }

        let plugins_alias = rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
            doc: Some("plugins".to_owned()),
            outline: false,
            section: None,
        })?;
        assert!(plugins_alias.body.contains("# Sharbh Roam Plugins"));
        assert!(!plugins_alias.headings.is_empty());

        let sec = rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
            doc: Some("roam.plugins".to_owned()),
            outline: false,
            section: Some("Discovery & Precedence".to_owned()),
        })?;
        assert!(sec.body.contains("Discovery & Precedence"));
        assert!(sec.body.contains("DevicePolicy"));
        assert!(!sec.body.contains("## CLI & Workflows"));

        let builtin = rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
            doc: Some("srx.things".to_owned()),
            outline: false,
            section: None,
        })?;
        assert!(builtin.body.contains("## Overview"));
        assert!(builtin.body.contains("## State & Policy"));
        assert!(builtin.body.contains("## Workflows"));

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn plugin_toggle_refuses_denied_and_inbox_decline_skips_admin_receipt()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("roam-guards")?;
        let state = base.join("state");
        std::fs::write(
            state.join("device-policy.json"),
            r#"{"own_folder":true,"allow_sources":[],"required_plugins":[],"denied_plugins":["srx.canvas"]}"#,
        )?;
        assert!(
            rt.handle_roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
                name: "srx.canvas".to_owned(),
                enabled: true,
                is_tv_kiosk: false,
            })
            .is_err()
        );
        assert!(
            rt.handle_roam_plugin_toggle(&srx_proto::RoamPluginToggleReq {
                name: "srx.canvas".to_owned(),
                enabled: false,
                is_tv_kiosk: false,
            })
            .is_err()
        );
        let apply = rt.handle_roam_plugin_apply()?;
        assert!(apply.refused_count >= 1);
        assert!(apply.errors.iter().any(|e| e.contains("srx.canvas")));

        let item1 = rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
            decision: "create".to_owned(),
            kind: Some(RoamRequestKind::Elevation),
            title: Some("Need admin".to_owned()),
            place_id: Some("global".to_owned()),
            ..RoamInboxRespondReq::default()
        })?;
        assert!(
            rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
                request_id: item1.request_id.clone(),
                decision: "submitted".to_owned(),
                granted_role: Some(RoamRole::Admin),
                approval_receipt_id: None,
                is_tv_kiosk: false,
                ..RoamInboxRespondReq::default()
            })
            .is_err()
        );
        let declined = rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
            request_id: item1.request_id,
            decision: "declined".to_owned(),
            granted_role: Some(RoamRole::Admin),
            approval_receipt_id: None,
            is_tv_kiosk: false,
            ..RoamInboxRespondReq::default()
        })?;
        assert_eq!(declined.status, "declined");

        let item2 = rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
            decision: "create".to_owned(),
            kind: Some(RoamRequestKind::Elevation),
            title: Some("Need admin approved".to_owned()),
            place_id: Some("global".to_owned()),
            ..RoamInboxRespondReq::default()
        })?;
        let approved = rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
            request_id: item2.request_id,
            decision: "submitted".to_owned(),
            granted_role: Some(RoamRole::Admin),
            approval_receipt_id: Some("rcpt-1".to_owned()),
            is_tv_kiosk: false,
            ..RoamInboxRespondReq::default()
        })?;
        assert_eq!(approved.status, "submitted");

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn presence_canvas_handoff_and_onboarding_enforce_strict_guards()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("roam-wave26-guards")?;

        let probe = "wave26-ro-probe";
        let ro = rt.handle_roam_presence_sync(&RoamPresenceSyncReq {
            session_id: probe.to_owned(),
            member: None,
        })?;
        assert!(ro.members.is_empty());
        assert!(
            !presence_registry()
                .lock()
                .map_err(|_| "presence lock poisoned")?
                .contains_key(probe),
            "read-only presence query must not insert unknown session"
        );
        assert!(
            rt.handle_roam_presence_sync(&RoamPresenceSyncReq {
                session_id: "   ".to_owned(),
                member: None,
            })
            .is_err()
        );
        assert!(
            rt.handle_roam_presence_sync(&RoamPresenceSyncReq {
                session_id: "s-valid".to_owned(),
                member: Some(RoamPresenceDto {
                    principal_id: " ".to_owned(),
                    display_name: "Blank".to_owned(),
                    is_agent: false,
                    role: RoamRole::Participant,
                    cursor_x: None,
                    cursor_y: None,
                    last_seen_ns: 0,
                }),
            })
            .is_err()
        );

        assert!(
            rt.handle_roam_canvas_op(&RoamCanvasOpReq {
                place_id: "global".to_owned(),
                author_id: "op".to_owned(),
                action: "bogus".to_owned(),
                tool: srx_proto::RoamCanvasTool::Text,
                payload_json: String::new(),
                is_tv_kiosk: false,
            })
            .is_err()
        );
        assert!(
            rt.handle_roam_canvas_op(&RoamCanvasOpReq {
                place_id: "global".to_owned(),
                author_id: "  ".to_owned(),
                action: "append".to_owned(),
                tool: srx_proto::RoamCanvasTool::Text,
                payload_json: r#"{"text":"hi"}"#.to_owned(),
                is_tv_kiosk: false,
            })
            .is_err()
        );

        assert!(
            rt.handle_roam_handoff_reset(&RoamHandoffResetReq {
                session_id: " ".to_owned(),
                summary: "summary".to_owned(),
                is_tv_kiosk: false,
            })
            .is_err()
        );
        assert!(
            rt.handle_roam_handoff_reset(&RoamHandoffResetReq {
                session_id: "s-1".to_owned(),
                summary: "   ".to_owned(),
                is_tv_kiosk: false,
            })
            .is_err()
        );

        let onb = rt.handle_roam_onboarding_sync(&RoamOnboardingDto {
            profile_id: "default".to_owned(),
            completed_mask: u32::MAX,
            current_step: 2,
            ..RoamOnboardingDto::default()
        })?;
        assert_eq!(onb.completed_mask, 0x0FFF);

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn place_thing_role_and_invite_handlers_validate_ids_bounds_and_roles()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("roam-wave27-validation")?;

        assert!(
            rt.handle_roam_place_upsert(&RoamPlaceDto {
                place_id: " global ".to_owned(),
                parent_id: Some("other".to_owned()),
                kind: RoamPlaceKind::Global,
                title: "Global".to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: false,
                archived: false,
                updated_ns: 0,
            })
            .is_err()
        );
        assert!(
            rt.handle_roam_place_upsert(&RoamPlaceDto {
                place_id: " p-1 ".to_owned(),
                parent_id: Some("p-1".to_owned()),
                kind: RoamPlaceKind::Project,
                title: "Self".to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: false,
                archived: false,
                updated_ns: 0,
            })
            .is_err()
        );

        assert!(
            rt.handle_roam_thing_upsert(&RoamThingDto {
                thing_id: "t-big".to_owned(),
                place_id: "global".to_owned(),
                kind: srx_proto::RoamThingKind::Document,
                inherit_mode: srx_proto::RoamInheritMode::OverrideHere,
                title: "Big".to_owned(),
                payload_json: "x".repeat(srx_proto::MAX_ROAM_INLINE_BYTES + 1),
                updated_ns: 0,
            })
            .is_err()
        );

        assert!(
            rt.handle_roam_role_set(&RoamRoleSetReq {
                place_id: "  ".to_owned(),
                principal_id: "alice".to_owned(),
                principal_kind: "person".to_owned(),
                role: RoamRole::Participant,
                ..RoamRoleSetReq::default()
            })
            .is_err()
        );
        assert!(
            rt.handle_roam_role_set(&RoamRoleSetReq {
                place_id: "global".to_owned(),
                principal_id: " ".to_owned(),
                principal_kind: "person".to_owned(),
                role: RoamRole::Participant,
                ..RoamRoleSetReq::default()
            })
            .is_err()
        );

        assert!(
            rt.handle_roam_invite_create(&RoamInviteCreateReq {
                scope_place_id: "  ".to_owned(),
                scope_thing_id: None,
                role: RoamRole::Participant,
                max_uses: 1,
                ttl_secs: 3600,
                is_tv_kiosk: false,
            })
            .is_err()
        );
        assert!(
            rt.handle_roam_invite_create(&RoamInviteCreateReq {
                scope_place_id: "global".to_owned(),
                scope_thing_id: None,
                role: RoamRole::None,
                max_uses: 1,
                ttl_secs: 3600,
                is_tv_kiosk: false,
            })
            .is_err()
        );

        assert!(
            rt.handle_roam_invite_revoke(&RoamInviteRevokeReq {
                invite_id: "  ".to_owned(),
                is_tv_kiosk: false,
            })
            .is_err()
        );

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn docs_subdoc_missing_rejected_and_steps_counts_only_live_invites()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("roam-wave32-docs-steps")?;

        let trimmed_doc = rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
            doc: Some(" srx.auth ".to_owned()),
            outline: false,
            section: None,
        })?;
        assert!(!trimmed_doc.body.is_empty());

        assert!(
            rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
                doc: Some("srx.auth:nonexistent".to_owned()),
                outline: false,
                section: None,
            })
            .is_err()
        );

        let plugin_dir = rt.config.state_dir.join("plugins").join("acme.local");
        let docs_dir = plugin_dir.join("docs");
        std::fs::create_dir_all(&docs_dir)?;
        std::fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"name":"acme.local","version":"1.0.0","title":"Acme Local","description":"Local test plugin","default":"on"}"#,
        )?;
        std::fs::write(docs_dir.join("guide.md"), "# Acme Guide\n\nHello subdoc.\n")?;

        let subdoc = rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
            doc: Some("acme.local:guide".to_owned()),
            outline: false,
            section: None,
        })?;
        assert!(subdoc.body.contains("Hello subdoc."));

        assert!(
            rt.handle_roam_docs_read(&srx_proto::RoamDocsReq {
                doc: Some("acme.local:missing".to_owned()),
                outline: false,
                section: None,
            })
            .is_err()
        );

        let _active = rt.handle_roam_invite_create(&RoamInviteCreateReq {
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Participant,
            max_uses: 2,
            ttl_secs: 3600,
            is_tv_kiosk: false,
        })?;
        let single_use = rt.handle_roam_invite_create(&RoamInviteCreateReq {
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Viewer,
            max_uses: 1,
            ttl_secs: 3600,
            is_tv_kiosk: false,
        })?;
        rt.handle_roam_role_set(&RoamRoleSetReq {
            place_id: "global".to_owned(),
            principal_id: "bob".to_owned(),
            principal_kind: "person".to_owned(),
            role: RoamRole::Viewer,
            invite_slug: Some(single_use.slug),
            approval_receipt_id: None,
            is_tv_kiosk: false,
        })?;
        rt.lock_roam_kernel()?.create_roam_invite(
            &srx_proto::RoamInviteDto {
                invite_id: "inv-expired".to_owned(),
                slug: "expired-slug".to_owned(),
                scope_place_id: "global".to_owned(),
                scope_thing_id: None,
                role: RoamRole::Viewer,
                max_uses: 0,
                used_count: 0,
                expires_ns: 1,
                revoked_ns: None,
            },
            1,
        )?;

        let info = rt.handle_roam_steps_info(&RoamStepsInfoReq {
            session_id: "default".to_owned(),
        })?;
        assert!(
            info.overview.contains("1 active invites"),
            "unexpected overview: {}",
            info.overview
        );

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn place_and_thing_upsert_block_global_archive_cycles_and_plugin_prefix()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("roam-wave34-invariants")?;

        assert!(
            rt.handle_roam_place_upsert(&RoamPlaceDto {
                place_id: "global".to_owned(),
                parent_id: None,
                kind: RoamPlaceKind::Global,
                title: "Global".to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: true,
                archived: true,
                updated_ns: 0,
            })
            .is_err()
        );

        rt.handle_roam_place_upsert(&RoamPlaceDto {
            place_id: "p-a".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: RoamPlaceKind::Project,
            title: "A".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 0,
        })?;
        rt.handle_roam_place_upsert(&RoamPlaceDto {
            place_id: "p-b".to_owned(),
            parent_id: Some("p-a".to_owned()),
            kind: RoamPlaceKind::Project,
            title: "B".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 0,
        })?;
        assert!(
            rt.handle_roam_place_upsert(&RoamPlaceDto {
                place_id: "p-a".to_owned(),
                parent_id: Some("p-b".to_owned()),
                kind: RoamPlaceKind::Project,
                title: "A".to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: false,
                archived: false,
                updated_ns: 0,
            })
            .is_err()
        );

        assert!(
            rt.handle_roam_thing_upsert(&RoamThingDto {
                thing_id: " plugin:srx.canvas ".to_owned(),
                place_id: "global".to_owned(),
                kind: srx_proto::RoamThingKind::SessionDefaults,
                inherit_mode: srx_proto::RoamInheritMode::OverrideHere,
                title: "Spoof".to_owned(),
                payload_json: "{\"enabled\":false}".to_owned(),
                updated_ns: 0,
            })
            .is_err()
        );
        let plugins = rt.handle_roam_plugin_list()?;
        let canvas = plugins
            .plugins
            .iter()
            .find(|p| p.name == "srx.canvas")
            .ok_or("missing srx.canvas")?;
        assert_eq!(canvas.verdict, srx_proto::RoamPluginVerdict::Active);

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn invite_create_validates_scope_place_and_seeds_global()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("invite-scope")?;

        let global_inv = rt.handle_roam_invite_create(&RoamInviteCreateReq {
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Participant,
            max_uses: 1,
            ttl_secs: 3600,
            is_tv_kiosk: false,
        })?;
        let redeemed = rt.handle_roam_role_set(&RoamRoleSetReq {
            principal_id: "alice".to_owned(),
            principal_kind: "person".to_owned(),
            invite_slug: Some(global_inv.slug),
            ..RoamRoleSetReq::default()
        })?;
        assert!(redeemed.accepted);
        assert_eq!(redeemed.place_id, "global");

        assert!(
            rt.handle_roam_invite_create(&RoamInviteCreateReq {
                scope_place_id: "missing-place".to_owned(),
                scope_thing_id: None,
                role: RoamRole::Viewer,
                max_uses: 1,
                ttl_secs: 3600,
                is_tv_kiosk: false,
            })
            .is_err()
        );

        rt.handle_roam_place_upsert(&RoamPlaceDto {
            place_id: "arch-place".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: RoamPlaceKind::Project,
            title: "Archived".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 0,
        })?;
        rt.handle_roam_place_archive(&srx_proto::RoamPlaceArchiveReq {
            place_id: "arch-place".to_owned(),
            restore: false,
            is_tv_kiosk: false,
        })?;
        assert!(
            rt.handle_roam_invite_create(&RoamInviteCreateReq {
                scope_place_id: "arch-place".to_owned(),
                scope_thing_id: None,
                role: RoamRole::Viewer,
                max_uses: 1,
                ttl_secs: 3600,
                is_tv_kiosk: false,
            })
            .is_err()
        );

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn steps_info_does_not_leak_presence_and_inbox_canvas_trim_invariants()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("steps-presence-trim")?;

        for i in 0..260 {
            let _ = rt.handle_roam_steps_info(&RoamStepsInfoReq {
                session_id: format!("probe-{i}"),
            })?;
        }
        let blank_steps = rt.handle_roam_steps_info(&RoamStepsInfoReq {
            session_id: "  ".to_owned(),
        })?;
        assert_eq!(blank_steps.session_id, "default");

        let joined = rt.handle_roam_presence_sync(&RoamPresenceSyncReq {
            session_id: "real-wave36".to_owned(),
            member: Some(RoamPresenceDto {
                principal_id: "op-wave36".to_owned(),
                display_name: "Wave36".to_owned(),
                is_agent: false,
                role: RoamRole::Participant,
                cursor_x: None,
                cursor_y: None,
                last_seen_ns: 0,
            }),
        })?;
        assert_eq!(joined.members.len(), 1);
        let _ = rt.handle_roam_presence_sync(&RoamPresenceSyncReq {
            session_id: "real-wave36".to_owned(),
            member: Some(RoamPresenceDto {
                principal_id: "op-wave36".to_owned(),
                display_name: "Wave36".to_owned(),
                is_agent: false,
                role: RoamRole::Participant,
                cursor_x: None,
                cursor_y: None,
                last_seen_ns: -1,
            }),
        })?;

        let created = rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
            request_id: "inbox-dup".to_owned(),
            decision: "create".to_owned(),
            title: Some("Approve deploy".to_owned()),
            ..RoamInboxRespondReq::default()
        })?;
        assert_eq!(created.status, "pending");
        let resolved = rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
            request_id: " inbox-dup ".to_owned(),
            decision: "submitted".to_owned(),
            ..RoamInboxRespondReq::default()
        })?;
        assert_eq!(resolved.status, "submitted");
        assert!(
            rt.handle_roam_inbox_respond(&RoamInboxRespondReq {
                request_id: "inbox-dup".to_owned(),
                decision: "create".to_owned(),
                title: Some("Clobber".to_owned()),
                ..RoamInboxRespondReq::default()
            })
            .is_err()
        );

        let ops_after_add = rt.handle_roam_canvas_op(&RoamCanvasOpReq {
            place_id: " global ".to_owned(),
            author_id: " op ".to_owned(),
            action: "ADD".to_owned(),
            tool: srx_proto::RoamCanvasTool::Text,
            payload_json: "{\"text\":\"hi\"}".to_owned(),
            is_tv_kiosk: false,
        })?;
        assert_eq!(ops_after_add.len(), 1);
        let ops_after_undo = rt.handle_roam_canvas_op(&RoamCanvasOpReq {
            place_id: "global".to_owned(),
            author_id: "op".to_owned(),
            action: "UNDO".to_owned(),
            tool: srx_proto::RoamCanvasTool::Text,
            payload_json: String::new(),
            is_tv_kiosk: false,
        })?;
        assert!(ops_after_undo.is_empty());

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }

    #[test]
    fn roam_wave40_runtime_wiring_search_instructions_handoff_people_mode_and_steps()
    -> Result<(), Box<dyn std::error::Error>> {
        let (rt, base) = temp_runtime("roam-wave40-wiring")?;

        let sess = rt.handle_chat_session_create(&srx_proto::ChatSessionCreateReq::default())?;
        let sess_id = sess.session_id;
        rt.handle_roam_place_upsert(&RoamPlaceDto {
            place_id: sess_id.clone(),
            parent_id: Some("global".to_owned()),
            kind: RoamPlaceKind::Session,
            title: "Wave 40 Session Place".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 0,
        })?;
        rt.handle_roam_thing_upsert(&RoamThingDto {
            thing_id: "t-global-rule".to_owned(),
            place_id: "global".to_owned(),
            kind: RoamThingKind::Instructions,
            inherit_mode: RoamInheritMode::Inherit,
            title: "GlobalRule".to_owned(),
            payload_json: r#"{"body":"Always write pure Rust."}"#.to_owned(),
            updated_ns: 0,
        })?;
        rt.handle_roam_thing_upsert(&RoamThingDto {
            thing_id: "t-global-old".to_owned(),
            place_id: "global".to_owned(),
            kind: RoamThingKind::Instructions,
            inherit_mode: RoamInheritMode::Inherit,
            title: "DeprecatedRule".to_owned(),
            payload_json: r#"{"body":"old"}"#.to_owned(),
            updated_ns: 0,
        })?;
        rt.handle_roam_thing_upsert(&RoamThingDto {
            thing_id: "t-sess-disable".to_owned(),
            place_id: sess_id.clone(),
            kind: RoamThingKind::Instructions,
            inherit_mode: RoamInheritMode::DisableHere,
            title: "DeprecatedRule".to_owned(),
            payload_json: "{}".to_owned(),
            updated_ns: 0,
        })?;
        rt.handle_roam_thing_upsert(&RoamThingDto {
            thing_id: "t-sess-local".to_owned(),
            place_id: sess_id.clone(),
            kind: RoamThingKind::Instructions,
            inherit_mode: RoamInheritMode::OverrideHere,
            title: "LocalRule".to_owned(),
            payload_json: r#"{"text":"Keep diffs small."}"#.to_owned(),
            updated_ns: 0,
        })?;

        let ctx = rt.resolve_roam_context_for_session(&sess_id, None);
        assert_eq!(ctx.place_id, sess_id);
        assert!(ctx.instructions.iter().any(|(t, b, src)| t == "GlobalRule"
            && b == "Always write pure Rust."
            && src.as_deref() == Some("global")));
        assert!(
            ctx.instructions
                .iter()
                .any(|(t, b, src)| t == "LocalRule" && b == "Keep diffs small." && src.is_none())
        );
        assert!(
            !ctx.instructions
                .iter()
                .any(|(t, _, _)| t == "DeprecatedRule")
        );

        assert!(prompt_mentions_agent("@srx fix"));
        assert!(prompt_mentions_agent("hey @Agent!"));
        assert!(prompt_mentions_agent("@pi"));
        assert!(!prompt_mentions_agent("foo@srx.dev"));
        assert!(!prompt_mentions_agent("@srxfoo"));
        assert!(!prompt_mentions_agent("plain message"));

        rt.handle_settings_update(&srx_proto::AntigravitySettingsUpdateReq {
            roam_chat_mode_default: Some("people".to_owned()),
            ..srx_proto::AntigravitySettingsUpdateReq::default()
        })?;

        let people_resp = rt.handle_chat_prompt(&srx_proto::ChatPromptReq {
            session_id: sess_id.clone(),
            prompt: "team check-in alpha-wave40".to_owned(),
            delivery: srx_proto::InboxDeliveryMode::default(),
            agent_mode: "Build".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        assert!(people_resp.assistant_text.is_empty());
        let alpha_hits = rt.handle_roam_search_messages(&RoamSearchMessagesReq {
            query: "alpha-wave40".to_owned(),
            place_id: Some(sess_id.clone()),
            limit: 10,
        })?;
        assert_eq!(alpha_hits.hits.len(), 1);
        assert_eq!(alpha_hits.hits[0].sender_label, "user");

        let agent_resp = rt.handle_chat_prompt(&srx_proto::ChatPromptReq {
            session_id: sess_id.clone(),
            prompt: "@srx inspect beta-wave40".to_owned(),
            delivery: srx_proto::InboxDeliveryMode::default(),
            agent_mode: "Build".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        assert!(!agent_resp.assistant_text.is_empty());
        let beta_hits = rt.handle_roam_search_messages(&RoamSearchMessagesReq {
            query: "beta-wave40".to_owned(),
            place_id: Some(sess_id.clone()),
            limit: 10,
        })?;
        // The reply of a live local model can repeat the word, so count only the user message.
        let user_beta_hits = beta_hits
            .hits
            .iter()
            .filter(|h| h.sender_label == "user")
            .count();
        assert_eq!(user_beta_hits, 1);

        let steps_before = rt.handle_roam_steps_info(&RoamStepsInfoReq {
            session_id: sess_id.clone(),
        })?;
        assert!(steps_before.steps.len() > 2);
        assert!(steps_before.steps.iter().any(|s| s.label.contains("Turn")));
        assert!(
            steps_before
                .prompt_summary
                .contains("2 effective instruction(s)")
        );
        assert!(steps_before.overview.contains("3 turn(s)"));

        std::thread::sleep(std::time::Duration::from_millis(2));
        rt.handle_roam_handoff_reset(&RoamHandoffResetReq {
            session_id: sess_id.clone(),
            summary: "Carry forward wave40 summary".to_owned(),
            is_tv_kiosk: false,
        })?;
        let steps_after_handoff = rt.handle_roam_steps_info(&RoamStepsInfoReq {
            session_id: sess_id.clone(),
        })?;
        assert!(
            steps_after_handoff
                .context_summary
                .contains("Context window: 0/")
        );
        assert!(
            steps_after_handoff
                .context_summary
                .contains("handoff active")
        );
        assert!(
            steps_after_handoff
                .steps
                .iter()
                .any(|s| s.kind == "handoff")
        );

        let sess_uuid = crate::opencode::parse_uuid16(&sess_id, "session_id")?;
        let nodes_after_handoff = rt.lock_roam_kernel()?.list_session_nodes(sess_uuid)?;
        assert_eq!(nodes_after_handoff.len(), 3);
        let ctx_after_handoff = rt.resolve_roam_context_for_session(&sess_id, None);
        let history = rt.build_roam_aware_history(&nodes_after_handoff, &ctx_after_handoff);
        assert_eq!(history.len(), 3);
        assert!(history[0].1.starts_with("[Roam Place Instructions:"));
        assert_eq!(history[1].1, "Acknowledged Place instructions.");
        assert_eq!(
            history[2].1,
            "[Roam Handoff Summary]\nCarry forward wave40 summary"
        );

        std::thread::sleep(std::time::Duration::from_millis(2));
        let post_handoff_resp = rt.handle_chat_prompt(&srx_proto::ChatPromptReq {
            session_id: sess_id.clone(),
            prompt: "post-handoff gamma-wave40".to_owned(),
            delivery: srx_proto::InboxDeliveryMode::default(),
            agent_mode: "Build".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        assert!(post_handoff_resp.assistant_text.is_empty());
        let steps_post = rt.handle_roam_steps_info(&RoamStepsInfoReq {
            session_id: sess_id.clone(),
        })?;
        assert!(steps_post.context_summary.contains("Context window: 1/"));

        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }
}
