//! Explicit trusted-local Linux consumer. Wire clients cannot select a host,
//! extract an execution-enabled Integration, or create an unregistered driver.
use super::{
    facade::{Caller, Integration, OperationSnapshot, OperationView},
    interaction::DecisionResult,
    marked_owner::Owner,
    native_actor::{Attached, NativeController},
    plain_host_file::StrictLinuxStartDeclaration,
    profile::CatalogEntry,
    request::{Command, Request},
};
use crate::{Error, Result, engine::Outcome};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

pub struct LinuxPlainSession {
    api: Arc<Mutex<Integration>>,
    caller: Arc<Caller>,
    declaration: PathBuf,
    catalog: Vec<CatalogEntry>,
}
/// Replay contains metadata only; it never creates another initial producer.
pub enum LinuxPlainStart {
    Replay(OperationView),
    Accepted {
        view: OperationView,
        controller: LinuxPlainController,
    },
}
pub struct LinuxPlainController {
    native: NativeController,
    caller: Arc<Caller>,
    operation: String,
    owner: Arc<Owner>,
}
/// Trusted-local lifetime for an already selected Linux family. The session
/// retains the same API and Caller even when Start fails before a receipt.
/// Always close it before discarding the containing runtime.
pub struct LinuxFamilySession {
    api: Arc<Mutex<Integration>>,
    caller: Arc<Caller>,
}
impl LinuxFamilySession {
    pub fn new(api: Arc<Mutex<Integration>>, caller: Arc<Caller>) -> Result<Self> {
        {
            let locked = api.lock().map_err(|_| Error::Storage)?;
            caller.check(&locked.store.connection, None)?;
        }
        Ok(Self { api, caller })
    }
    pub fn start(&self, request: &Request) -> Result<LinuxPlainStart> {
        start_managed_family(&self.api, &self.caller, request)
    }
    pub fn snapshot(&self, operation: &str) -> Result<OperationSnapshot> {
        self.api
            .lock()
            .map_err(|_| Error::Storage)?
            .snapshot(&self.caller, operation)
    }
    /// Only finish obligations already incurred by this exact Caller Arc.
    /// Revocation does not restore business authority or authorize new work.
    pub async fn close(&self) -> Result<()> {
        let mut failed = false;
        let prefixes = super::unconfirmed_start::incurred(&self.caller);
        for prefix in &prefixes {
            if prefix.prepare_cleanup().is_err() {
                failed = true;
            }
        }
        let owners = super::marked_owner::incurred(&self.caller);
        for owner in owners {
            if owner.close_once().await.is_err() {
                failed = true;
            }
        }
        for prefix in prefixes {
            if prefix.confirm_cleanup().is_err() {
                failed = true;
            }
        }
        if failed { Err(Error::Busy) } else { Ok(()) }
    }
}
impl Drop for LinuxFamilySession {
    fn drop(&mut self) {
        for prefix in super::unconfirmed_start::incurred(&self.caller) {
            prefix.fence();
        }
        for owner in super::marked_owner::incurred(&self.caller) {
            owner.request_stop();
        }
    }
}

/// Start the already selected Linux family through the same managed custody
/// used by local consumers. This is a trusted in-process entry, not wire host
/// selection. A replay never returns a new controller or producer.
fn start_managed_family(
    original: &Arc<Mutex<Integration>>,
    caller: &Arc<Caller>,
    request: &Request,
) -> Result<LinuxPlainStart> {
    let Command::Start {
        workflow, revision, ..
    } = request.command()
    else {
        return Err(Error::Transition);
    };
    if super::unconfirmed_start::blocked(caller) {
        return Err(Error::Busy);
    }
    let mut api = original.lock().map_err(|_| Error::Storage)?;
    api.store.consistent_read(|store| {
        caller.check(&store.connection, Some((workflow, revision)))?;
        let bundle = super::facade::Bundle::read(&store.connection, workflow, revision)?;
        if bundle.profile != "interactive_v1"
            || !bundle
                .definition
                .integration_worker
                .as_ref()
                .is_some_and(|worker| {
                    worker.mode == crate::code::integration_worker::LINUX_FAMILY_MODE
                })
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    })?;
    let (view, owner) = api.start_local_owned(caller, request, original)?;
    let Some(owner) = owner else {
        return Ok(LinuxPlainStart::Replay(view));
    };
    let attached = match Attached::new_initial(owner.clone()) {
        Ok(attached) => attached,
        Err(error) => {
            owner.request_stop();
            return Err(error);
        }
    };
    Ok(LinuxPlainStart::Accepted {
        view,
        controller: LinuxPlainController {
            native: attached.controller(),
            caller: caller.clone(),
            operation: owner.control().authority.operation.clone(),
            owner,
        },
    })
}

impl LinuxPlainSession {
    /// Adopt the server's actual paired Caller; never mint a profile identity.
    pub(super) fn paired(
        api: Integration,
        caller: Arc<Caller>,
        declaration: PathBuf,
        catalog: Vec<CatalogEntry>,
    ) -> Result<Self> {
        if catalog.is_empty() {
            return Err(Error::Configuration);
        }
        Ok(Self {
            api: Arc::new(Mutex::new(api)),
            caller,
            declaration,
            catalog,
        })
    }
    pub(super) fn new(
        api: Integration,
        caller: Caller,
        declaration: PathBuf,
        catalog: Vec<CatalogEntry>,
    ) -> Result<Self> {
        if catalog.is_empty() {
            return Err(Error::Configuration);
        }
        Ok(Self {
            api: Arc::new(Mutex::new(api)),
            caller: Arc::new(caller),
            declaration,
            catalog,
        })
    }
    /// Read-only transport context with the SAME authenticated Caller Arc.
    /// Never returns the capable Integration held by this session.
    pub(super) fn mcp_context(&self) -> Result<(Integration, Arc<Caller>)> {
        let api = self.api.lock().map_err(|_| Error::Storage)?;
        Ok((
            Integration::open(api.store.database_path())?,
            self.caller.clone(),
        ))
    }
    pub(super) fn acp_context(&self) -> Result<(Integration, Arc<Caller>)> {
        self.mcp_context()
    }
    pub(super) fn start_http(
        &self,
        caller: &Arc<Caller>,
        request: &Request,
    ) -> Result<LinuxPlainStart> {
        self.acp_preflight(caller, request)?;
        self.start_owned(request)
    }
    pub(super) fn acp_preflight(&self, caller: &Arc<Caller>, request: &Request) -> Result<()> {
        if !Arc::ptr_eq(caller, &self.caller) {
            return Err(Error::PermissionDenied);
        }
        let Command::Start {
            workflow, revision, ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        if !self
            .catalog
            .iter()
            .any(|entry| entry.workflow == *workflow && entry.revision == *revision)
        {
            return Err(Error::PermissionDenied);
        }
        let api = self.api.lock().map_err(|_| Error::Storage)?;
        api.store.consistent_read(|store| {
            caller.check(&store.connection, Some((workflow, revision)))?;
            let bundle = super::facade::Bundle::read(&store.connection, workflow, revision)?;
            // The exact same narrow Plain shape is qualified for this carrier;
            // negotiation differs, not the set of native execution privileges.
            if !api.linux_mcp_supported(&bundle)? {
                return Err(Error::PermissionDenied);
            }
            Ok(())
        })
    }
    pub(super) fn start_acp(
        &self,
        caller: &Arc<Caller>,
        conversation: &super::conversation::Conversation,
        request: &Request,
    ) -> Result<LinuxPlainStart> {
        self.acp_preflight(caller, request)?;
        conversation.check(caller)?;
        self.start_context(request, Some(conversation))
    }
    pub(super) fn mcp_tools(&self, forms: bool) -> Result<Vec<serde_json::Value>> {
        let api = self.api.lock().map_err(|_| Error::Storage)?;
        super::mcp::tools_for_mode(&api, &self.caller, &self.catalog, forms, true)
    }
    pub(super) fn mcp_prepare(
        &self,
        tool: &str,
        arguments: &serde_json::Value,
        forms: bool,
    ) -> Result<Request> {
        let api = self.api.lock().map_err(|_| Error::Storage)?;
        super::mcp::prepare_mode(
            &api,
            &self.caller,
            &self.catalog,
            tool,
            arguments,
            forms,
            true,
        )
        .map(|(_, request)| request)
    }
    pub(super) fn mcp_caller_matches(
        &self,
        caller: &Caller,
        broker: &super::mcp_form::Broker,
    ) -> bool {
        std::ptr::eq(caller, self.caller.as_ref()) && Arc::ptr_eq(&broker.caller, &self.caller)
    }
    pub(super) fn fence(&self) {
        for prefix in super::unconfirmed_start::incurred(&self.caller) {
            prefix.fence();
        }
        for owner in super::marked_owner::incurred(&self.caller) {
            owner.request_stop();
        }
    }
    pub fn snapshot(&self, operation: &str) -> Result<OperationSnapshot> {
        self.api
            .lock()
            .map_err(|_| Error::Storage)?
            .snapshot(&self.caller, operation)
    }
    /// The whole durable Start→original Owner prefix is synchronous. No await,
    /// response publication or external producer closure can split custody.
    pub fn start(&mut self, request: &Request) -> Result<LinuxPlainStart> {
        self.start_owned(request)
    }
    pub(super) fn start_owned(&self, request: &Request) -> Result<LinuxPlainStart> {
        self.start_context(request, None)
    }
    fn start_context(
        &self,
        request: &Request,
        conversation: Option<&super::conversation::Conversation>,
    ) -> Result<LinuxPlainStart> {
        let Command::Start {
            workflow, revision, ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        if !self
            .catalog
            .iter()
            .any(|entry| entry.workflow == *workflow && entry.revision == *revision)
        {
            return Err(Error::PermissionDenied);
        }
        if super::unconfirmed_start::blocked(&self.caller) {
            return Err(Error::Busy);
        }
        let current = StrictLinuxStartDeclaration::read_current(&self.declaration)?;
        let original = self.api.clone();
        let mut api = original.lock().map_err(|_| Error::Storage)?;
        api.store.consistent_read(|store| {
            current.metadata().validate_catalog(store, &self.catalog)?;
            let bundle = super::facade::Bundle::read(&store.connection, workflow, revision)?;
            if bundle.profile != "interactive_v1"
                || bundle.definition.plain_agent_custody.is_none()
                || bundle.definition.integration_worker.is_some()
            {
                return Err(Error::PermissionDenied);
            }
            Ok(())
        })?;
        let (view, owner) = if let Some(conversation) = conversation {
            api.start_local_owned_context(&self.caller, request, &original, Some(conversation))?
        } else {
            api.start_local_owned(&self.caller, request, &original)?
        };
        let Some(owner) = owner else {
            return Ok(LinuxPlainStart::Replay(view));
        };
        let attached = match Attached::new_initial(owner.clone()) {
            Ok(attached) => attached,
            Err(error) => {
                owner.request_stop();
                return Err(error);
            }
        };
        let operation = owner.control().authority.operation.clone();
        Ok(LinuxPlainStart::Accepted {
            view,
            controller: LinuxPlainController {
                native: attached.controller(),
                caller: self.caller.clone(),
                operation,
                owner,
            },
        })
    }
    /// Continue only incurred original cleanup for this exact session Arc.
    /// This remains available after a dropped response/controller; no new start.
    pub async fn close(&self) -> Result<()> {
        self.close_inner(false).await
    }
    /// Every incurred original Owner gets polled under the transport's shared
    /// deadline; one blocked close must not starve the remaining lifetimes.
    pub(super) async fn close_mcp(&self) -> Result<()> {
        self.close_inner(true).await
    }
    pub(super) async fn close_acp(&self) -> Result<()> {
        self.close_inner(true).await
    }
    async fn close_inner(&self, concurrent: bool) -> Result<()> {
        let mut failed = false;
        let prefixes = super::unconfirmed_start::incurred(&self.caller);
        for prefix in &prefixes {
            if prefix.prepare_cleanup().is_err() {
                failed = true;
            }
        }
        // Do not retry a newly failed cleanup in the same call: each actual
        // Owner is enumerated once, after prefix preparation has finished.
        let owners = super::marked_owner::incurred(&self.caller);
        if concurrent {
            for result in
                futures_util::future::join_all(owners.iter().map(|owner| owner.close_once())).await
            {
                if result.is_err() {
                    failed = true;
                }
            }
        } else {
            for owner in owners {
                if owner.close_once().await.is_err() {
                    failed = true;
                }
            }
        }
        for prefix in prefixes {
            if prefix.confirm_cleanup().is_err() {
                failed = true;
            }
        }
        if failed { Err(Error::Busy) } else { Ok(()) }
    }
}
impl Drop for LinuxPlainSession {
    fn drop(&mut self) {
        for prefix in super::unconfirmed_start::incurred(&self.caller) {
            prefix.fence();
        }
        for owner in super::marked_owner::incurred(&self.caller) {
            owner.request_stop();
        }
    }
}
impl LinuxPlainController {
    pub(super) fn acp_control(&self, caller: &Arc<Caller>) -> Result<super::control::Control> {
        if !Arc::ptr_eq(caller, &self.caller) {
            return Err(Error::PermissionDenied);
        }
        Ok(self.owner.control())
    }
    pub(super) async fn start_acp_producer<F, Fut>(
        &self,
        caller: &Arc<Caller>,
        observer: crate::engine::Observer,
        producer: F,
    ) -> Result<()>
    where
        F: FnOnce(super::live::LiveController) -> Fut,
        Fut: std::future::Future<Output = Result<serde_json::Value>> + Send + 'static,
    {
        if !Arc::ptr_eq(caller, &self.caller) {
            return Err(Error::PermissionDenied);
        }
        self.owner
            .start_producer(observer, None, move |live, _| producer(live))
            .await
    }
    pub(super) async fn acp_result(&self) -> Result<serde_json::Value> {
        self.owner.wait().await
    }
    /// Only the retained transport can substitute its broker for the unused
    /// initial command queue. The SAME Owner admits exactly one producer.
    pub(super) async fn start_mcp_broker(&self, broker: super::mcp_form::Broker) -> Result<()> {
        if !Arc::ptr_eq(&self.caller, &broker.caller) {
            return Err(Error::PermissionDenied);
        }
        self.owner.start_broker(broker).await
    }
    pub(super) async fn mcp_result(&self) -> Result<serde_json::Value> {
        self.owner.wait().await
    }
    pub(super) fn fence(&self) {
        self.owner.request_stop();
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }
    pub fn epoch(&self) -> u64 {
        self.native.epoch()
    }
    /// Exactly one explicit initial drive. Inspection, replay and decisions
    /// never invoke this path, nor can an acquired Paused controller use it.
    pub async fn drive_initial(&self) -> Result<Outcome> {
        self.native.drive_initial(&self.caller).await
    }
    pub fn decide(&self, request: &Request) -> Result<DecisionResult> {
        self.native.decide(&self.caller, request)
    }
    /// Commit only the answer using this session's actual paired Caller.
    pub fn answer_question(&self, request: &Request) -> Result<super::QuestionReceipt> {
        self.native.answer_question(&self.caller, request)
    }
    pub async fn continue_operation(&self, request: &Request) -> Result<Outcome> {
        self.native.continue_operation(&self.caller, request).await
    }

    pub fn cancel(&self, request: &Request) -> Result<OperationView> {
        self.native.cancel(&self.caller, request)
    }
    pub async fn close(&self) -> Result<()> {
        self.owner.close_once().await
    }
    pub fn released(&self) -> bool {
        self.native.released()
    }
}
