//! Candidate NoCode HTTP recovery over the existing exact owning actor.
//! Native/profile/platform promotion retains its independent evidence gates.
use super::*;

fn current(service: &Service, operation: &str) -> Result<Option<Arc<Driver>>> {
    Ok(service
        .drivers
        .lock()
        .map_err(|_| Error::Storage)?
        .get(operation)
        .cloned())
}
fn view(
    api: &Integration,
    client: &Client,
    operation: &str,
    request: &Request,
    status: StatusCode,
) -> Response {
    let expected = match request.command() {
        Command::Detach {
            controller_epoch, ..
        } => Some(*controller_epoch),
        Command::Attach {
            controller_epoch, ..
        } => controller_epoch.checked_add(1),
        _ => None,
    };
    let Some(expected) = expected else {
        return source(Error::Transition);
    };
    match snapshot(api, &client.caller, operation) {
        // Bind the returned snapshot, not an earlier inspect that can race a
        // concurrent acquisition after actual owner completion.
        Ok(value) => match value["operation"]["controllerEpoch"].as_u64() {
            Some(epoch) if epoch == expected => respond(status, value),
            Some(_) => source(Error::Conflict),
            None => source(Error::Corrupt),
        },
        Err(error) => source(error),
    }
}
pub(super) async fn request(
    service: &Arc<Service>,
    client: &Arc<Client>,
    api: Integration,
    operation: &str,
    request: &Request,
) -> Response {
    // Policy only; this cannot accept cleanup, prove D or acquire authority.
    match crate::integration::cleanup::authorized_detach::public_eligible(
        &api.store,
        &client.caller,
        operation,
    ) {
        Ok(true) => {}
        Ok(false) => return failure(StatusCode::CONFLICT, "unsupported_capability"),
        Err(error) => return source(error),
    }
    match request.command() {
        Command::Detach { .. } => detach(service, client, api, operation, request).await,
        Command::Attach { .. } => attach(service, client, api, operation, request).await,
        _ => failure(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}
async fn detach(
    service: &Arc<Service>,
    client: &Arc<Client>,
    api: Integration,
    operation: &str,
    request: &Request,
) -> Response {
    let driver = match current(service, operation) {
        Ok(Some(driver)) => driver,
        Ok(None) => return failure(StatusCode::CONFLICT, "busy"),
        Err(error) => return source(error),
    };
    match driver.completed_detach(&client.caller, request).await {
        Ok(true) => return view(&api, client, operation, request, StatusCode::OK),
        Ok(false) => {}
        Err(error) => return source(error),
    }
    if let Err(error) = driver.begin_detach(&client.caller, request).await {
        // Completion may have won between these two serialized observations.
        return match driver.completed_detach(&client.caller, request).await {
            Ok(true) => view(&api, client, operation, request, StatusCode::OK),
            Ok(false) => source(error),
            Err(current_error) => source(current_error),
        };
    }
    // The caller bounds this whole request, including admission/body waits.
    // Only its waiter is discarded; Driver owns every actual cleanup resource.
    driver.wait_stopped().await;
    match driver.completed_detach(&client.caller, request).await {
        Ok(true) => view(&api, client, operation, request, StatusCode::OK),
        Ok(false) => failure(StatusCode::CONFLICT, "operation_pending"),
        Err(error) => source(error),
    }
}
async fn attach(
    service: &Arc<Service>,
    client: &Arc<Client>,
    api: Integration,
    operation: &str,
    request: &Request,
) -> Response {
    match current(service, operation) {
        Ok(Some(driver)) => match driver
            .resume_acquired_installation(&client.caller, request, service.worker.as_deref())
            .await
        {
            Ok(true) => return view(&api, client, operation, request, StatusCode::ACCEPTED),
            Ok(false) => {}
            Err(error) => return source(error),
        },
        Ok(None) => {}
        Err(error) => return source(error),
    }
    // A matching original unknown Pending may already show Active at the next
    // epoch. Do not reject it with an outer phase/current-old-epoch test.
    let pending = match api.begin_detached_acquisition(&client.caller, request) {
        Ok(pending) => pending,
        Err(error) => return source(error),
    };
    let controller = match pending.confirm(&client.caller) {
        Ok(controller) => controller,
        Err(error) => return source(error),
    };
    // No await, serialization or fallible preparation between confirmed-owner
    // delivery and registration in positive custody.
    let driver = match Driver::register(controller, client.caller.clone()) {
        Ok(driver) => driver,
        Err(error) => return source(error),
    };
    match service.drivers.lock() {
        Ok(mut drivers) => {
            drivers.insert(operation.to_owned(), driver.clone());
        }
        Err(_) => {
            driver.request_stop();
            return source(Error::Storage);
        }
    }
    if let Err(error) = driver.launch_acquired(
        "approval_v1",
        Arc::new(|_| Ok(())),
        service.worker.as_deref(),
    ) {
        // No dispatch occurred. Preserve the actual uninstalled Controller and
        // Engine for an explicit matching installation continuation.
        return source(error);
    }
    view(&api, client, operation, request, StatusCode::ACCEPTED)
}
