//! Ephemeral child birth, confined to the real synchronous fan-out factory.
//! This is neither a persisted token nor business/native cleanup authority.
use super::guard::{self, Authority};
use crate::{
    Error, Result,
    event::{self, Event},
    state::{FlowStatus, NodeStatus},
    store::{self, sql},
};
use rusqlite::{Connection, OptionalExtension, functions::FunctionFlags};
use std::{
    marker::PhantomData,
    path::PathBuf,
    rc::Rc,
    sync::{Arc, Mutex, MutexGuard, atomic::Ordering},
};

/// Acquire before the Engine Store mutex, matching callback fence lock order.
pub(crate) struct Gate<'a> {
    authority: &'a Arc<Authority>,
    _held: MutexGuard<'a, ()>,
}
impl<'a> Gate<'a> {
    pub(crate) fn lock(authority: &'a Arc<Authority>) -> Result<Self> {
        let held = authority.callback_gate.lock().map_err(|_| Error::Storage)?;
        if !authority.live.load(Ordering::Acquire) {
            return Err(Error::PermissionDenied);
        }
        Ok(Self {
            authority,
            _held: held,
        })
    }
}
#[derive(Clone)]
pub(crate) struct Context {
    state: Arc<Mutex<Option<Plan>>>,
    controller: guard::Context,
    #[cfg(all(test, feature = "test-hooks"))]
    fault: Arc<Mutex<TestState>>,
}
// Closed fault vocabulary: tests cannot receive or construct a birth capability.
#[cfg(all(test, feature = "test-hooks"))]
#[derive(Clone, Copy)]
pub(crate) enum TestFault {
    Reenter,
    Poison,
    WrongParent,
    WrongAttempt,
    WrongIndex,
    WrongChild,
    ConsumeThenReuse,
}
#[cfg(all(test, feature = "test-hooks"))]
#[derive(Default)]
struct TestState {
    fault: Option<TestFault>,
    outcome: Option<TestOutcome>,
}
#[cfg(all(test, feature = "test-hooks"))]
#[derive(Debug, Default)]
pub(crate) struct TestOutcome {
    pub reentered_busy: bool,
    pub poisoned: bool,
    pub calls: Vec<bool>,
}
struct Plan {
    id: String,
    parent: String,
    parent_node: store::NodeInstance,
    events: Vec<(String, String)>,
    attempt: u32,
    index: i64,
    child: String,
    authority: Arc<Authority>,
    database: PathBuf,
    armed: bool,
    consumed: bool,
    failed: bool,
}
pub(crate) fn register(connection: &Connection, controller: &guard::Context) -> Result<Context> {
    let context = Context {
        state: Arc::default(),
        controller: controller.clone(),
        #[cfg(all(test, feature = "test-hooks"))]
        fault: Arc::default(),
    };
    let captured = context.clone();
    sql(connection.create_scalar_function(
        "acpflow_birth_expected",
        4,
        FunctionFlags::SQLITE_UTF8,
        move |args| {
            let mut slot = captured
                .state
                .lock()
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            let Some(plan) = slot.as_mut() else {
                return Ok(false);
            };
            let actual = captured
                .controller
                .lock()
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            let owned = actual
                .as_ref()
                .is_some_and(|authority| Arc::ptr_eq(authority, &plan.authority));
            let lock = plan
                .authority
                .lock
                .lock()
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            let matches = owned
                && plan.authority.live.load(Ordering::Acquire)
                && lock
                    .as_ref()
                    .is_some_and(|lock| lock.proves(&plan.database, &plan.authority.operation))
                && plan.armed
                && !plan.consumed
                && !plan.failed
                && args.get::<String>(0)? == plan.parent
                && args.get::<i64>(1)? == i64::from(plan.attempt)
                && args.get::<i64>(2)? == plan.index
                && args.get::<String>(3)? == plan.child;
            if matches {
                plan.consumed = true;
                plan.armed = false;
            } else {
                plan.failed = true;
            }
            Ok(matches)
        },
    ))?;
    Ok(context)
}
#[derive(Clone)]
pub(crate) struct Input {
    pub database: PathBuf,
    pub parent: store::NodeInstance,
    pub index: usize,
    pub child: String,
    pub node: String,
    pub snapshot_hash: String,
    pub input_hash: String,
    pub workspace_hash: String,
    pub events: Vec<(String, String)>,
}
/// The lifetime retains the actual gate; Rc makes this scope non-Send/non-Sync.
pub(crate) struct Scope<'a> {
    context: Context,
    input: Input,
    authority: Arc<Authority>,
    id: String,
    _gate: PhantomData<&'a ()>,
    _local: PhantomData<Rc<()>>,
}
impl<'a> Scope<'a> {
    pub(crate) fn begin(
        connection: &Connection,
        context: &Context,
        gate: Option<&'a Gate<'_>>,
        input: Input,
        _factory: crate::fan_out::BirthKey,
    ) -> Result<Option<Self>> {
        if connection.is_autocommit() {
            return Err(Error::PermissionDenied);
        }
        if guard::version(connection)? != 2 {
            return Ok(None);
        }
        let root: Option<String> = sql(connection.query_row(
            &format!("SELECT {}", super::guard2::root("?1")),
            [&input.parent.flow_instance_id],
            |row| row.get(0),
        ))?;
        let Some(root) = root else { return Ok(None) };
        let gate = gate.ok_or(Error::PermissionDenied)?;
        if root != gate.authority.flow
            || input.child != crate::fan_out::child_id(&input.parent, input.index)
        {
            return Err(Error::PermissionDenied);
        }
        let existing: bool = sql(connection.query_row("SELECT EXISTS(SELECT 1 FROM flow_instances WHERE id=?1) OR EXISTS(SELECT 1 FROM event_log WHERE flow_instance_id=?1) OR EXISTS(SELECT 1 FROM fan_out_children WHERE child_flow_id=?1)", [&input.child], |row| row.get(0)))?;
        if existing {
            return Err(Error::Conflict);
        }
        let batch = crate::fan_out::FrozenBatch::read(&input.parent)?;
        let flow = store::get_flow(connection, &input.parent.flow_instance_id)?;
        let spec = flow
            .definition
            .definition
            .nodes
            .iter()
            .find_map(|node| match node {
                crate::definition::Node::Agent(agent) if agent.id == input.parent.node_id => {
                    agent.fan_out.as_ref()
                }
                _ => None,
            })
            .ok_or(Error::Corrupt)?;
        if input.index >= batch.items.len() || batch.invalid || batch.items.len() > spec.max_items {
            return Err(Error::Corrupt);
        }
        let loaded =
            crate::definition::LoadedDefinition::from_frozen_audit(flow.definition.clone())?;
        let collector = loaded
            .definition
            .nodes
            .iter()
            .find_map(|node| match node {
                crate::definition::Node::Agent(agent) if agent.id == input.parent.node_id => {
                    Some(agent)
                }
                _ => None,
            })
            .ok_or(Error::Corrupt)?;
        let child_definition = loaded.fan_out_child(collector)?;
        let mut expected = child_definition.freeze();
        expected.execution_policy = flow.definition.execution_policy.clone();
        expected.engine_semantics = flow.definition.engine_semantics.clone();
        crate::vault::bindings::inherit(&flow.definition, &mut expected)?;
        crate::agent_process::macos_bindings::inherit(&flow.definition, &mut expected)?;
        crate::agent_process::plain_bindings::inherit_fan_out(
            &flow.definition,
            &mut expected,
            &input.parent.node_id,
            &flow.workspace,
        )?;
        let expected_input =
            serde_json::json!({"prompt": batch.prompts[input.index], "context": flow.input});
        let entry = child_definition
            .definition
            .nodes
            .first()
            .ok_or(Error::Corrupt)?
            .id();
        if event::digest(event::encode(&expected)?.as_bytes()) != input.snapshot_hash
            || event::digest(event::encode(&expected_input)?.as_bytes()) != input.input_hash
            || event::digest(flow.workspace.to_str().ok_or(Error::Workspace)?.as_bytes())
                != input.workspace_hash
            || input.node != store::node_instance_id(&input.child, entry)
        {
            return Err(Error::Corrupt);
        }
        let mut slot = context.state.lock().map_err(|_| Error::Storage)?;
        if let Some(plan) = slot.as_mut() {
            plan.failed = true;
            return Err(Error::Busy);
        }
        let id = uuid::Uuid::new_v4().to_string();
        *slot = Some(Plan {
            id: id.clone(),
            parent: input.parent.id.clone(),
            parent_node: input.parent.clone(),
            events: input.events.clone(),
            attempt: input.parent.attempt,
            index: i64::try_from(input.index).map_err(|_| Error::Corrupt)?,
            child: input.child.clone(),
            authority: gate.authority.clone(),
            database: input.database.clone(),
            armed: false,
            consumed: false,
            failed: false,
        });
        drop(slot);
        let scope = Self {
            context: context.clone(),
            input,
            authority: gate.authority.clone(),
            id,
            _gate: PhantomData,
            _local: PhantomData,
        };
        scope.check(connection)?;
        Ok(Some(scope))
    }
    /// Fresh root authority at each stage, never the unborn child's legacy default.
    pub(crate) fn check(&self, connection: &Connection) -> Result<()> {
        check_authority(
            connection,
            &self.context,
            &self.id,
            &self.authority,
            &self.input.database,
            &self.input.parent,
        )
    }
    pub(crate) fn events(&self, connection: &Connection, events: &[Event]) -> Result<()> {
        self.check(connection)?;
        let actual = events
            .iter()
            .map(|event| (event.event_id.clone(), event.content_hash.clone()))
            .collect::<Vec<_>>();
        if actual != self.input.events {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    pub(crate) fn arm_link(&self, connection: &Connection) -> Result<()> {
        self.check(connection)?;
        let (snapshot, input, workspace): (String, String, String) = sql(connection.query_row(
            "SELECT definition_snapshot,input,workspace FROM flow_instances WHERE id=?1",
            [&self.input.child],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ))?;
        let count: i64 = sql(connection.query_row(
            "SELECT count(*) FROM node_instances WHERE flow_instance_id=?1",
            [&self.input.child],
            |row| row.get(0),
        ))?;
        let node = store::get_node(connection, &self.input.node)?;
        if event::digest(snapshot.as_bytes()) != self.input.snapshot_hash
            || event::digest(input.as_bytes()) != self.input.input_hash
            || event::digest(workspace.as_bytes()) != self.input.workspace_hash
            || count != 1
            || node.flow_instance_id != self.input.child
            || node.status != NodeStatus::Pending
            || node.attempt != 1
        {
            return Err(Error::Corrupt);
        }
        let child = store::get_flow(connection, &self.input.child)?;
        crate::vault::bindings::verify(connection, &child)?;
        let mut slot = self.context.state.lock().map_err(|_| Error::Storage)?;
        let plan = slot
            .as_mut()
            .filter(|plan| plan.id == self.id && !plan.failed && !plan.armed && !plan.consumed)
            .ok_or(Error::PermissionDenied)?;
        plan.armed = true;
        Ok(())
    }
    pub(crate) fn verify(&self, connection: &Connection) -> Result<()> {
        self.check(connection)?;
        let slot = self.context.state.lock().map_err(|_| Error::Storage)?;
        if !slot
            .as_ref()
            .is_some_and(|plan| plan.id == self.id && plan.consumed && !plan.armed && !plan.failed)
        {
            return Err(Error::PermissionDenied);
        }
        drop(slot);
        let linked: Option<String> = sql(connection.query_row("SELECT child_flow_id FROM fan_out_children WHERE parent_node_id=?1 AND parent_attempt=?2 AND item_index=?3",
            rusqlite::params![self.input.parent.id, self.input.parent.attempt, i64::try_from(self.input.index).map_err(|_| Error::Corrupt)?], |row| row.get(0)).optional())?;
        let root: Option<String> = sql(connection.query_row(
            &format!("SELECT {}", super::guard2::root("?1")),
            [&self.input.child],
            |row| row.get(0),
        ))?;
        if linked.as_deref() != Some(self.input.child.as_str())
            || root.as_deref() != Some(self.authority.flow.as_str())
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}
impl Drop for Scope<'_> {
    fn drop(&mut self) {
        // Poison remains poisoned: recovering here only removes capabilities.
        let mut slot = self
            .context
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.as_ref().is_some_and(|plan| plan.id == self.id) {
            *slot = None;
        }
    }
}

fn check_authority(
    connection: &Connection,
    context: &Context,
    id: &str,
    authority: &Arc<Authority>,
    database: &std::path::Path,
    expected_parent: &store::NodeInstance,
) -> Result<()> {
    {
        let slot = context.state.lock().map_err(|_| Error::Storage)?;
        if !slot
            .as_ref()
            .is_some_and(|plan| plan.id == id && !plan.failed)
        {
            return Err(Error::PermissionDenied);
        }
    }
    let actual_file: String = sql(connection.query_row(
        "SELECT file FROM pragma_database_list WHERE name='main'",
        [],
        |row| row.get(0),
    ))?;
    if std::fs::canonicalize(actual_file)
        .map_err(|_| Error::Storage)?
        .as_path()
        != database
    {
        return Err(Error::PermissionDenied);
    }
    let current = context
        .controller
        .lock()
        .map_err(|_| Error::Storage)?
        .clone();
    if !current
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, authority))
        || !authority.live.load(Ordering::Acquire)
        || !authority
            .lock
            .lock()
            .map_err(|_| Error::Storage)?
            .as_ref()
            .is_some_and(|lock| lock.proves(database, &authority.operation))
    {
        return Err(Error::PermissionDenied);
    }
    let root: Option<String> = sql(connection.query_row(
        &format!("SELECT {}", super::guard2::root("?1")),
        [&expected_parent.flow_instance_id],
        |row| row.get(0),
    ))?;
    if root.as_deref() != Some(authority.flow.as_str()) {
        return Err(Error::PermissionDenied);
    }
    guard::check(connection, &expected_parent.flow_instance_id)?;
    let parent = store::get_node(connection, &expected_parent.id)?;
    let flow = store::get_flow(connection, &parent.flow_instance_id)?;
    if parent.status != NodeStatus::Running
        || parent.attempt != expected_parent.attempt
        || parent.input_snapshot != expected_parent.input_snapshot
        || flow.status != FlowStatus::Running
        || !flow.current_node_ids.contains(&parent.id)
    {
        return Err(Error::AgentCancelled);
    }
    Ok(())
}

impl Context {
    #[cfg(all(test, feature = "test-hooks"))]
    pub(crate) fn test_fault(&self, fault: TestFault) {
        let mut state = self.fault.lock().unwrap();
        assert!(state.fault.is_none() && state.outcome.is_none());
        state.fault = Some(fault);
    }
    #[cfg(all(test, feature = "test-hooks"))]
    pub(crate) fn test_outcome(&self) -> Option<TestOutcome> {
        self.fault.lock().unwrap().outcome.take()
    }
    pub(crate) fn before_event(
        &self,
        connection: &Connection,
        event: &event::NewEvent,
    ) -> Result<()> {
        let binding = {
            let mut slot = self.state.lock().map_err(|_| Error::Storage)?;
            let Some(plan) = slot.as_mut() else {
                return Ok(());
            };
            if plan.failed
                || !plan.events.iter().any(|(id, hash)| {
                    id == &event.event_id
                        && event
                            .content_hash()
                            .as_ref()
                            .is_ok_and(|actual| actual == hash)
                })
            {
                plan.failed = true;
                return Err(Error::PermissionDenied);
            }
            (
                plan.id.clone(),
                plan.authority.clone(),
                plan.database.clone(),
                plan.parent_node.clone(),
            )
        };
        check_authority(
            connection, self, &binding.0, &binding.1, &binding.2, &binding.3,
        )
    }
}

#[cfg(all(test, feature = "test-hooks"))]
impl Scope<'_> {
    pub(crate) fn test_after_begin(
        &self,
        connection: &Connection,
        gate: Option<&Gate<'_>>,
        factory: crate::fan_out::BirthKey,
    ) {
        let fault = {
            let mut state = self.context.fault.lock().unwrap();
            match state.fault {
                Some(TestFault::Reenter | TestFault::Poison) => state.fault.take(),
                _ => None,
            }
        };
        let mut outcome = TestOutcome::default();
        match fault {
            Some(TestFault::Reenter) => {
                outcome.reentered_busy = matches!(
                    Scope::begin(connection, &self.context, gate, self.input.clone(), factory),
                    Err(Error::Busy)
                );
            }
            Some(TestFault::Poison) => {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _held = self.context.state.lock().unwrap();
                    panic!("closed test-only birth-state poison");
                }));
                outcome.poisoned = result.is_err() && self.context.state.is_poisoned();
            }
            _ => return,
        }
        self.context.fault.lock().unwrap().outcome = Some(outcome);
        // Never force an error here: the real next event check must refuse.
    }
    pub(crate) fn test_after_arm(&self, connection: &Connection) {
        let Some(fault) = self.context.fault.lock().unwrap().fault.take() else {
            return;
        };
        let mut parent = self.input.parent.id.clone();
        let mut attempt = i64::from(self.input.parent.attempt);
        let mut index = i64::try_from(self.input.index).unwrap();
        let mut child = self.input.child.clone();
        match fault {
            TestFault::WrongParent => parent.push_str("-wrong"),
            TestFault::WrongAttempt => attempt += 1,
            TestFault::WrongIndex => index += 1,
            TestFault::WrongChild => child.push_str("-wrong"),
            TestFault::ConsumeThenReuse => {}
            _ => panic!("unexpected unconsumed pre-event fault"),
        }
        let query = |parent: &str, attempt: i64, index: i64, child: &str| {
            connection
                .query_row(
                    "SELECT acpflow_birth_expected(?1,?2,?3,?4)",
                    rusqlite::params![parent, attempt, index, child],
                    |row| row.get::<_, bool>(0),
                )
                .unwrap()
        };
        let first = query(&parent, attempt, index, &child);
        let second = query(
            &self.input.parent.id,
            i64::from(self.input.parent.attempt),
            i64::try_from(self.input.index).unwrap(),
            &self.input.child,
        );
        self.context.fault.lock().unwrap().outcome = Some(TestOutcome {
            calls: vec![first, second],
            ..Default::default()
        });
        // The unchanged real lineage INSERT/verify decides transaction outcome.
    }
}
