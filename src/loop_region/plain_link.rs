//! Historical role lineage only. This cannot create native or send authority.
//! Callers supply the authenticated events of the same database snapshot.
use super::*;

pub(crate) struct NativeRoleLink {
    flow: String,
    born: (String, u32),
    current: (String, u32),
    nonce: String,
}
pub(crate) struct NativeRoleBinding<'a> {
    pub born: &'a NodeInstance,
    pub birth_attempt: u32,
    pub current: &'a NodeInstance,
    pub attempt: u32,
    pub nonce: &'a str,
}
impl NativeRoleLink {
    pub(crate) fn matches(
        &self,
        flow: &str,
        born: (&str, u32),
        current: (&str, u32),
        nonce: &str,
    ) -> bool {
        self.flow == flow
            && self.born.0 == born.0
            && self.born.1 == born.1
            && self.current.0 == current.0
            && self.current.1 == current.1
            && self.nonce == nonce
    }
}
fn event_attempt(event: &Event, node: &NodeInstance) -> Result<u32> {
    event
        .event_id
        .strip_prefix(&format!("{}:", node.id))
        .and_then(|value| value.split(':').next())
        .and_then(|value| value.parse().ok())
        .ok_or(Error::Corrupt)
}
fn ready_owner(connection: &Connection, role: &Role, ready: &Event) -> Result<Owner> {
    // Archived rows retain the raw hint committed by the immutable Ready hash.
    // Audit payload session_id may be masked and is never used as this proof.
    let mut query = sql(connection.prepare("SELECT flow_instance_id,owner_node_id,owner_attempt,runtime_fingerprint,resume_token,last_event_seq FROM loop_role_owners WHERE role_key=?1 AND last_event_seq=?2 UNION SELECT flow_instance_id,owner_node_id,owner_attempt,runtime_fingerprint,resume_token,last_event_seq FROM loop_session_history WHERE role_key=?1 AND last_event_seq=?2"))?;
    let rows = sql(query.query_map(params![role.key, ready.seq], |row| {
        Ok(Owner {
            flow: row.get(0)?,
            node: row.get(1)?,
            attempt: row.get(2)?,
            fingerprint: row.get(3)?,
            token: row.get(4)?,
            seq: row.get(5)?,
        })
    }))?
    .collect::<rusqlite::Result<Vec<_>>>()
    .map_err(|_| Error::Storage)?;
    let owner = rows.first().ok_or(Error::Corrupt)?.clone();
    if rows.iter().any(|other| other != &owner)
        || owner.fingerprint != role.fingerprint
        || owner.flow != ready.flow_instance_id
        || ready.node_instance_id.as_deref() != Some(&owner.node)
        || ready.kind != "SessionReady"
        || ready.payload["role_history_version"] != 1
    {
        return Err(Error::Corrupt);
    }
    let generation = ready.payload["generation"].as_u64().ok_or(Error::Corrupt)?;
    if ready.event_id != format!("{}:{}:SessionReady:{generation}", owner.node, owner.attempt) {
        return Err(Error::Corrupt);
    }
    authenticate(connection, &owner)?;
    Ok(owner)
}
fn same_role(connection: &Connection, event: &Event, target: &Role, flow: &str) -> Result<bool> {
    if event.flow_instance_id != flow || event.payload["_engine_audit_only"] == true {
        return Ok(false);
    }
    let Some(id) = event.node_instance_id.as_deref() else {
        return Ok(false);
    };
    let node = store::get_node(connection, id)?;
    Ok(role(connection, &node)?
        .is_some_and(|role| role.key == target.key && role.fingerprint == target.fingerprint))
}

pub(crate) fn native_role_link(
    connection: &Connection,
    events: &[Event],
    binding: NativeRoleBinding<'_>,
    through: i64,
) -> Result<NativeRoleLink> {
    let NativeRoleBinding {
        born,
        birth_attempt,
        current,
        attempt,
        nonce,
    } = binding;
    if born.flow_instance_id != current.flow_instance_id
        || born.node_id != current.node_id
        || born.region_id.is_none()
        || born.region_id != current.region_id
        || born
            .iteration
            .is_none_or(|old| current.iteration.is_none_or(|next| old >= next))
        || attempt != 1
    {
        return Err(Error::Corrupt);
    }
    let target = role(connection, current)?.ok_or(Error::Corrupt)?;
    let original = role(connection, born)?.ok_or(Error::Corrupt)?;
    if target.key != original.key || target.fingerprint != original.fingerprint {
        return Err(Error::Corrupt);
    }
    let birth_ready = events
        .iter()
        .find(|event| {
            event.seq <= through
                && event.kind == "SessionReady"
                && event.node_instance_id.as_deref() == Some(&born.id)
                && event.payload["agent_launch_nonce"].as_str() == Some(nonce)
                && event_attempt(event, born).ok() == Some(birth_attempt)
        })
        .ok_or(Error::Corrupt)?;
    for event in events
        .iter()
        .filter(|event| event.seq > birth_ready.seq && event.seq <= through)
    {
        if matches!(
            event.kind.as_str(),
            "LoopSessionRebuilt" | "NodeFailedRouted" | "NodeFailureDefaulted"
        ) && same_role(connection, event, &target, &current.flow_instance_id)?
        {
            return Err(Error::Corrupt);
        }
    }
    let is_ready = |event: &&Event| event.kind == "SessionReady";
    let mut latest = None;
    for event in events
        .iter()
        .filter(|event| event.seq <= through)
        .filter(is_ready)
    {
        if same_role(connection, event, &target, &current.flow_instance_id)? {
            latest = Some(event);
        }
    }
    let latest = latest.ok_or(Error::Corrupt)?;
    if latest.node_instance_id.as_deref() != Some(&current.id)
        || latest.payload["agent_launch_nonce"].as_str() != Some(nonce)
        || event_attempt(latest, current)? != attempt
    {
        return Err(Error::Corrupt);
    }
    if latest.seq == through
        && !events.iter().any(|event| {
            event.seq.checked_add(1) == Some(through)
                && event.kind == "LoopSessionTransfer"
                && event.node_instance_id == latest.node_instance_id
        })
    {
        // A real Ready after a transfer must not resurrect a nonce replaced by
        // a newer native launch. Write-time checks see the preceding prefix too.
        let mut previous = None;
        for event in events
            .iter()
            .filter(|event| event.seq < through && event.kind == "SessionReady")
        {
            if same_role(connection, event, &target, &current.flow_instance_id)? {
                previous = Some(event);
            }
        }
        let previous = previous.ok_or(Error::Corrupt)?;
        if previous.node_instance_id != latest.node_instance_id
            || previous.payload["agent_launch_nonce"].as_str() != Some(nonce)
            || event_attempt(previous, current)? != attempt
        {
            return Err(Error::Corrupt);
        }
    }
    let mut cursor = current.clone();
    cursor.attempt = attempt;
    let mut limit = through;
    let mut remaining = current.iteration.ok_or(Error::Corrupt)?;
    loop {
        if cursor.id == born.id {
            if cursor.attempt != birth_attempt {
                return Err(Error::Corrupt);
            }
            break;
        }
        if remaining == 0 {
            return Err(Error::Corrupt);
        }
        remaining -= 1;
        let first = events
            .iter()
            .find(|event| {
                event.seq <= limit
                    && event.kind == "SessionReady"
                    && event.payload["_engine_audit_only"] != true
                    && event.node_instance_id.as_deref() == Some(&cursor.id)
                    && event.payload["agent_launch_nonce"].as_str() == Some(nonce)
                    && event_attempt(event, &cursor).ok() == Some(cursor.attempt)
            })
            .ok_or(Error::Corrupt)?;
        let transfer = events
            .iter()
            .find(|event| event.seq.checked_add(1) == Some(first.seq))
            .filter(|event| {
                event.kind == "LoopSessionTransfer"
                    && event.node_instance_id == first.node_instance_id
                    && event.flow_instance_id == current.flow_instance_id
            })
            .ok_or(Error::Corrupt)?;
        let mut source = None;
        for event in events
            .iter()
            .filter(|event| event.seq < transfer.seq && event.kind == "SessionReady")
        {
            if same_role(connection, event, &target, &current.flow_instance_id)? {
                source = Some(event);
            }
        }
        let source = source.ok_or(Error::Corrupt)?;
        if source.payload["agent_launch_nonce"].as_str() != Some(nonce) {
            return Err(Error::Corrupt);
        }
        let old = ready_owner(connection, &target, source)?;
        let next = ready_owner(connection, &target, first)?;
        let mut previous = store::get_node(connection, &old.node)?;
        previous.attempt = old.attempt;
        if next.node != cursor.id
            || next.attempt != cursor.attempt
            || next.token != old.token
            || previous.region_id != cursor.region_id
            || previous.node_id != cursor.node_id
            || previous
                .iteration
                .is_none_or(|old| cursor.iteration.is_none_or(|next| old >= next))
            || cursor.attempt != 1
            || !events.iter().any(|event| {
                event.seq < transfer.seq
                    && event.kind == "NodeComplete"
                    && event.event_id
                        == format!("{}:{}:NodeComplete", previous.id, previous.attempt)
            })
            || !events.iter().any(|event| {
                event.seq < transfer.seq
                    && event.kind == "NodeStart"
                    && event.event_id == format!("{}:{}:NodeStart", cursor.id, cursor.attempt)
            })
        {
            return Err(Error::Corrupt);
        }
        let expected = store::node_event(
            &cursor,
            "LoopSessionTransfer",
            json!({
                "role_key": target.key, "runtime_fingerprint": target.fingerprint,
                "old_node_id": old.node, "old_attempt": old.attempt,
                "old_owner_hash": store::session_owner_for(connection, &previous)?,
                "new_owner_hash": store::session_owner_for(connection, &cursor)?,
                "hint_hash": event::digest(old.token.as_bytes()),
            }),
        );
        if !transfer.same_content(&expected) {
            return Err(Error::Corrupt);
        }
        for event in events
            .iter()
            .filter(|event| event.seq > source.seq && event.seq <= first.seq)
        {
            if matches!(
                event.kind.as_str(),
                "LoopSessionRebuilt" | "NodeFailedRouted" | "NodeFailureDefaulted"
            ) && same_role(connection, event, &target, &current.flow_instance_id)?
            {
                return Err(Error::Corrupt);
            }
        }
        cursor = previous;
        limit = source.seq;
    }
    Ok(NativeRoleLink {
        flow: current.flow_instance_id.clone(),
        born: (born.id.clone(), birth_attempt),
        current: (current.id.clone(), attempt),
        nonce: nonce.to_owned(),
    })
}
