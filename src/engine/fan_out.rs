use super::*;

impl Engine {
    pub(super) async fn fan_out(
        &self,
        definition: &LoadedDefinition,
        agent: &crate::definition::AgentNode,
        parent: &NodeInstance,
        token: CancellationToken,
    ) -> Result<Envelope> {
        use crate::definition::FanOutFailurePolicy;
        let spec = agent.fan_out.as_ref().ok_or(Error::Corrupt)?;
        let batch = crate::fan_out::FrozenBatch::read(parent)?;
        if batch.invalid {
            return Err(Error::Template);
        }
        if batch.items.len() > spec.max_items {
            return Err(Error::Corrupt);
        }
        let child_definition = definition.fan_out_child(agent)?;
        let mut running = tokio::task::JoinSet::new();
        let mut launched = std::collections::BTreeSet::new();
        let mut waiting = false;
        'coordinate: loop {
            let flow_status = self
                .state
                .store
                .lock()
                .unwrap()
                .flow(&parent.flow_instance_id)?
                .status;
            if token.is_cancelled() || flow_status.terminal() {
                let children = self
                    .state
                    .store
                    .lock()
                    .unwrap()
                    .fan_out_children(&parent.id, parent.attempt)?;
                for id in &children {
                    if !self.state.store.lock().unwrap().flow(id)?.status.terminal() {
                        self.cancel(id)?;
                    }
                }
                while let Some(result) = running.join_next().await {
                    result.map_err(|_| Error::Agent)??;
                }
                self.reap_fan_out(agent, &children).await;
                return Err(Error::AgentCancelled);
            }
            let children = self
                .state
                .store
                .lock()
                .unwrap()
                .fan_out_children(&parent.id, parent.attempt)?;
            let mut failed = self.state.store.lock().unwrap().fan_out_failure(parent)?;
            if spec.failure_policy == FanOutFailurePolicy::FailFast && failed.is_none() {
                for id in &children {
                    let store = self.state.store.lock().unwrap();
                    let child = store.flow(id)?;
                    let node = store.nodes(id)?.into_iter().next().ok_or(Error::Corrupt)?;
                    if matches!(child.status, FlowStatus::Failed | FlowStatus::Cancelled)
                        || node.status == NodeStatus::Failed
                    {
                        failed = Some(node.error_class.unwrap_or(ErrorClass::Permanent));
                        break;
                    }
                }
                if let Some(class) = failed {
                    self.state
                        .write(|store| store.latch_fan_out_failure(parent, class))?;
                }
            }
            if failed.is_some() {
                for id in &children {
                    // Decide under the same Store lock as termination: a committed failure
                    // must not be reclassified as cancellation before its driver seals it.
                    let cancel = self.state.write(|store| {
                        if store.flow(id)?.status.terminal() {
                            return Ok(false);
                        }
                        let node = store.nodes(id)?.into_iter().next().ok_or(Error::Corrupt)?;
                        if node.status == NodeStatus::Failed {
                            store.terminate(id, FlowStatus::Failed, "node_failure_exhausted")?;
                            Ok(false)
                        } else {
                            store.terminate(id, FlowStatus::Cancelled, "external_cancel")?;
                            Ok(true)
                        }
                    })?;
                    if cancel && let Some(token) = self.active.lock().unwrap().get(id) {
                        token.cancel();
                    }
                }
            }
            if failed.is_none() {
                // Existing children always resume before new indices are allocated.
                for id in &children {
                    if running.len() >= spec.concurrency {
                        break;
                    }
                    let status = self.state.store.lock().unwrap().flow(id)?.status;
                    if status.terminal() || launched.contains(id) {
                        continue;
                    }
                    launched.insert(id.clone());
                    #[cfg(all(windows, feature = "integration"))]
                    let retained = self.retained_family_driver()?;
                    let engine = self.clone();
                    let id = id.clone();
                    let work = async move {
                        #[cfg(all(windows, feature = "integration"))]
                        if let Some(original) = retained {
                            return original.drive_child(&id).await;
                        }
                        engine.drive_child(&id).await
                    };
                    #[cfg(feature = "integration")]
                    self.owned_family.spawn(&mut running, work)?;
                    #[cfg(not(feature = "integration"))]
                    running.spawn(work);
                }
                while running.len() < spec.concurrency
                    && children.len() + launched.iter().filter(|id| !children.contains(id)).count()
                        < batch.items.len()
                {
                    let count = self
                        .state
                        .store
                        .lock()
                        .unwrap()
                        .fan_out_children(&parent.id, parent.attempt)?
                        .len();
                    if count >= batch.items.len() {
                        break;
                    }
                    // Match callback fence ordering: never wait for the gate
                    // while holding Engine's Store mutex.
                    let created = {
                        #[cfg(feature = "integration")]
                        if let Some(authority) = &self.native_authority {
                            let gate = crate::integration::birth::Gate::lock(authority)?;
                            self.state.write(|store| {
                                store.create_guarded_fan_out_child(
                                    parent,
                                    count,
                                    &child_definition,
                                    &gate,
                                )
                            })
                        } else {
                            self.state.write(|store| {
                                store.create_fan_out_child(parent, count, &child_definition)
                            })
                        }
                        #[cfg(not(feature = "integration"))]
                        self.state.write(|store| {
                            store.create_fan_out_child(parent, count, &child_definition)
                        })
                    };
                    let id = match created {
                        Ok(id) => id,
                        Err(Error::Transition) => {
                            if self
                                .state
                                .store
                                .lock()
                                .unwrap()
                                .fan_out_children(&parent.id, parent.attempt)?
                                .len()
                                == count
                            {
                                // A committed child failure is the only admissible refusal.
                                let ids = self
                                    .state
                                    .store
                                    .lock()
                                    .unwrap()
                                    .fan_out_children(&parent.id, parent.attempt)?;
                                let store = self.state.store.lock().unwrap();
                                let failed = ids.iter().any(|id| {
                                    store.flow(id).is_ok_and(|f| {
                                        matches!(
                                            f.status,
                                            FlowStatus::Failed | FlowStatus::Cancelled
                                        )
                                    }) || store.nodes(id).is_ok_and(|ns| {
                                        ns.iter().any(|n| n.status == NodeStatus::Failed)
                                    })
                                });
                                if !failed {
                                    return Err(Error::Corrupt);
                                }
                            }
                            break;
                        }
                        Err(Error::AgentCancelled) => continue 'coordinate,
                        Err(error) => return Err(error),
                    };
                    launched.insert(id.clone());
                    #[cfg(all(windows, feature = "integration"))]
                    let retained = self.retained_family_driver()?;
                    let engine = self.clone();
                    let work = async move {
                        #[cfg(all(windows, feature = "integration"))]
                        if let Some(original) = retained {
                            return original.drive_child(&id).await;
                        }
                        engine.drive_child(&id).await
                    };
                    #[cfg(feature = "integration")]
                    self.owned_family.spawn(&mut running, work)?;
                    #[cfg(not(feature = "integration"))]
                    running.spawn(work);
                }
            }
            if running.is_empty() {
                if let Some(class) = failed {
                    self.reap_fan_out(agent, &children).await;
                    return Err(if class == ErrorClass::Transient {
                        Error::Agent
                    } else {
                        Error::Template
                    });
                }
                if waiting {
                    return Err(Error::AwaitingHuman);
                }
                let ids = self
                    .state
                    .store
                    .lock()
                    .unwrap()
                    .fan_out_children(&parent.id, parent.attempt)?;
                if ids.len() != batch.items.len() {
                    continue;
                }
                self.reap_fan_out(agent, &ids).await;
                let mut outputs = Vec::new();
                for id in ids {
                    let child = self
                        .state
                        .store
                        .lock()
                        .unwrap()
                        .nodes(&id)?
                        .into_iter()
                        .next()
                        .ok_or(Error::Corrupt)?;
                    let status = self.state.store.lock().unwrap().flow(&id)?.status;
                    if !status.terminal() {
                        return Err(Error::Corrupt);
                    }
                    let envelope = if let Some(output) = child.output_envelope.clone() {
                        output
                    } else {
                        let usage = match self.attempt_usage(&child) {
                            Ok(usage) => usage,
                            Err(Error::Corrupt)
                                if !self
                                    .state
                                    .store
                                    .lock()
                                    .unwrap()
                                    .events(Some(&child.flow_instance_id))?
                                    .iter()
                                    .any(|e| e.kind == "prompt_dispatch") =>
                            {
                                zero_usage()
                            }
                            Err(error) => return Err(error),
                        };
                        let mut metadata = meta(&child);
                        metadata.finished_at = child
                            .finished_at
                            .clone()
                            .unwrap_or_else(|| metadata.started_at.clone());
                        Envelope::normalize(
                            metadata,
                            String::new(),
                            if status == FlowStatus::Cancelled {
                                StopReason::Cancelled
                            } else {
                                StopReason::Error
                            },
                            usage,
                            None,
                        )?
                    };
                    outputs.push(envelope.as_value()?);
                }
                let mut envelope = Envelope::normalize(
                    meta(parent),
                    String::new(),
                    StopReason::EndTurn,
                    zero_usage(),
                    None,
                )?;
                envelope.structured = Value::Array(outputs);
                envelope.structured_provenance = Some("fan_out".into());
                return Ok(envelope);
            }
            tokio::select! {
                result=running.join_next()=> {
                    let outcome = result.ok_or(Error::Corrupt)?.map_err(|_|Error::Agent)??;
                    waiting |= matches!(outcome.status,FlowStatus::WaitingHuman|FlowStatus::WaitingSignal);
                }
                _=token.cancelled()=> {}
                _=tokio::time::sleep(Duration::from_millis(100))=>{}
            }
        }
    }
    async fn reap_fan_out(&self, agent: &crate::definition::AgentNode, children: &[String]) {
        for id in children {
            let instance = crate::store::node_instance_id(id, &agent.id);
            self.pool.close_key((&agent.runtime, &instance)).await;
        }
    }
}
