//! Independent v0.14.5 protected host/profile tests. No native child is started.
#![cfg(windows)]
use super::*;
use crate::{
    definition::LoadedDefinition,
    integration::{plain_host_file::PlainHostFile, question::QuestionPolicy, request::Request},
};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

struct Lab {
    root: PathBuf,
    private: PathBuf,
    db: PathBuf,
    host: PathBuf,
    profile: PathBuf,
    helper: PathBuf,
    definition: LoadedDefinition,
    questions: QuestionPolicy,
}
fn write_private(path: &Path, bytes: &[u8]) {
    let file = PrivateFile::new(path).unwrap();
    let lock = file
        .try_lock()
        .unwrap_or_else(|_| panic!("private fixture lock unavailable"));
    file.write(bytes, false, &lock).unwrap();
}
fn make_lab(questions: bool, guard2: bool) -> Lab {
    let temp = tempfile::Builder::new()
        .prefix("acpflow-plain-host-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let _preserved = temp.keep();
    eprintln!("PLAIN_HOST_TASK_ROOT={}", root.display());
    let private = root.join("protected");
    PrivateFile::create_directory(&private).unwrap();
    let db = root.join("engine.db");
    let mut api = Integration::setup(Store::open(&db).unwrap()).unwrap();
    if questions {
        api.store.enable_integration_questions().unwrap();
    }
    drop(api);
    if guard2 {
        crate::integration::upgrade::guard2(&db, &private.join("original.db")).unwrap();
    }
    let source = PathBuf::from(
        std::env::var_os("M3_WIN_NORMAL_LAUNCHER").expect("reviewed helper input required"),
    );
    assert!(source.is_absolute() && source.is_file());
    let helper = root.join("pinned-launcher.exe");
    std::fs::copy(source, &helper).unwrap();
    std::fs::write(
        root.join("response.schema.json"),
        br#"{"type":"object","properties":{"answer":{"type":"string"}},"required":["answer"]}"#,
    )
    .unwrap();
    let definition_path = root.join("flow.json");
    std::fs::write(
        &definition_path,
        serde_json::to_vec(&json!({"acpflow_version":"1",
            "flow":{"id":"host_review","contract_version":"1"},
            "runtimes":{"local":{"command":helper,"args":[]}},
            "nodes":[{"id":"worker","type":"agent","runtime":"local",
                "permission":"require_approval","input":{"template":"Synthetic test"},
                "output_contract":{"structured":"json_final","schema_ref":"response.schema.json"}}],
            "edges":[{"id":"begin","from":"start","to":"worker"},
                {"id":"end","from":"worker","to":"end"}]}))
        .unwrap(),
    )
    .unwrap();
    let definition = LoadedDefinition::load(&definition_path).unwrap();
    let questions = QuestionPolicy::parse(
        &serde_json::to_vec(&json!({"v":1,"nodes":{"worker":{"pick":{
            "non_secret":true,"schema":{"type":"object","properties":{
                "answer":{"type":"string"}},"required":["answer"]}}}}}))
        .unwrap(),
    )
    .unwrap();
    Lab {
        host: private.join("host.json"),
        profile: private.join("profile.json"),
        root,
        private,
        db,
        helper,
        definition,
        questions,
    }
}
impl Lab {
    fn create_host(&self) {
        PlainHostFile::create(&self.host, &self.db, "worker", &self.helper).unwrap();
    }
    fn provision(&self, profile: &Path, host: &Path, workflow: &str) -> Result<Vec<CatalogEntry>> {
        LaunchProfile::provision_plain_interactive(
            profile,
            &self.db,
            &[Registration {
                id: workflow,
                definition: &self.definition,
                workspace: &self.root,
            }],
            &self.questions,
            host,
        )
    }
    fn variant(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.private.join(name);
        write_private(&path, &serde_json::to_vec(value).unwrap());
        path
    }
    fn host_value(&self) -> Value {
        serde_json::from_slice(&PrivateFile::new(&self.host).unwrap().read().unwrap()).unwrap()
    }
    fn facts(&self) -> (i64, i64, Vec<(String, String, String)>) {
        Store::with_read_only_snapshot(&self.db, |s| {
            let operations = sql(s.connection.query_row(
                "SELECT count(*) FROM integration_operations", [], |r| r.get(0),
            ))?;
            let enabled = sql(s.connection.query_row(
                "SELECT count(*) FROM integration_principals WHERE enabled=1", [], |r| r.get(0),
            ))?;
            let mut statement = sql(s.connection.prepare(
                "SELECT workflow_id,revision,bundle FROM integration_catalog ORDER BY workflow_id,revision",
            ))?;
            let rows = sql(statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))))?;
            Ok((operations, enabled, sql(rows.collect())?))
        }).unwrap()
    }
}
fn start_request(entry: &CatalogEntry, key: &str) -> Request {
    Request::parse(
        &serde_json::to_vec(&json!({"v":1,"action":"start",
        "workflow":entry.workflow,"revision":entry.revision,"input":{},
        "idempotencyKey":key}))
        .unwrap(),
    )
    .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn independent_plain_host_paired_v1_and_public_preparation_refusal() {
    let lab = make_lab(true, true);
    lab.create_host();
    let catalog = lab
        .provision(&lab.profile, &lab.host, "host_review")
        .unwrap();
    let profile_bytes = PrivateFile::new(&lab.profile).unwrap().read().unwrap();
    // Do not print/assert full credential material or its random token.
    let material: Value = serde_json::from_slice(&profile_bytes).unwrap();
    let mut keys = material
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "catalog",
            "database",
            "installation",
            "principal",
            "token",
            "version"
        ]
    );
    assert_eq!(material["version"], 1);
    let old = LaunchProfile::open(&lab.profile).unwrap();
    let (mut unpaired, old_caller) = old.connect().unwrap();
    let before = lab.facts();
    assert!(matches!(
        unpaired.start(&old_caller, &start_request(&catalog[0], "unpaired")),
        Err(Error::PermissionDenied)
    ));
    assert_eq!(lab.facts(), before);
    let (profile, host) = LaunchProfile::open_with_plain_host(&lab.profile, &lab.host).unwrap();
    let (mut paired, caller) = profile.connect_with_plain_host(&host).unwrap();
    let mut controller = paired
        .start(&caller, &start_request(&catalog[0], "public-drive"))
        .unwrap()
        .controller
        .unwrap();
    let flow = controller.flow_id().to_owned();
    let baseline = paired
        .store
        .events(Some(&flow))
        .unwrap()
        .iter()
        .map(crate::event::encode)
        .collect::<Result<Vec<_>>>()
        .unwrap();
    assert!(matches!(
        controller.drive(Arc::new(|_| Ok(())), None).await,
        Err(Error::PermissionDenied)
    ));
    assert!(paired.store.agent_launches(&flow).unwrap().is_empty());
    assert_eq!(
        paired
            .store
            .events(Some(&flow))
            .unwrap()
            .iter()
            .map(crate::event::encode)
            .collect::<Result<Vec<_>>>()
            .unwrap(),
        baseline
    );
    assert!(matches!(
        controller.into_live(&caller, Arc::new(|_| Ok(())), None),
        Err(Error::PermissionDenied)
    ));
    assert!(paired.store.agent_launches(&flow).unwrap().is_empty());
    // Compare only a digest: never expose random credential bytes in a failure.
    assert_eq!(
        crate::event::digest(&PrivateFile::new(&lab.profile).unwrap().read().unwrap()),
        crate::event::digest(&profile_bytes)
    );
}

#[test]
fn independent_plain_host_strict_json_refuses_without_admission() {
    let lab = make_lab(true, true);
    lab.create_host();
    let original = lab.host_value();
    let text = serde_json::to_string(&original).unwrap();
    let mut samples = vec![
        format!("{{\"version\":1,{}", &text[1..]).into_bytes(),
        text.replace("\"version\":1", "\"version\":1.0")
            .into_bytes(),
        vec![b' '; 65537],
    ];
    for field in ["version", "database", "installation", "nodes"] {
        let mut v = original.clone();
        v[field] = Value::Null;
        samples.push(serde_json::to_vec(&v).unwrap());
    }
    let mut unknown = original.clone();
    unknown["unexpected"] = json!(true);
    samples.push(serde_json::to_vec(&unknown).unwrap());
    let mut nested = original.clone();
    nested["nodes"]["worker"]["launcher"]["unexpected"] = json!(0);
    samples.push(serde_json::to_vec(&nested).unwrap());
    let node = serde_json::to_string(&original["nodes"]["worker"]).unwrap();
    let duplicate_nodes = format!("{{\"worker\":{node},\"worker\":{node}}}");
    samples.push(
        text.replace(
            &serde_json::to_string(&original["nodes"]).unwrap(),
            &duplicate_nodes,
        )
        .into_bytes(),
    );
    let before = lab.facts();
    for (index, bytes) in samples.iter().enumerate() {
        let path = lab.private.join(format!("invalid-{index}.json"));
        if bytes.len() > crate::vault::private_file::MAX_BYTES {
            // Preserve an actual private leaf ACL while exceeding only its size.
            write_private(&path, b" ");
            std::fs::write(&path, bytes).unwrap();
        } else {
            write_private(&path, bytes);
        }
        assert!(
            PlainHostFile::read(&path).is_err(),
            "invalid host sample {index}"
        );
    }
    assert_eq!(lab.facts(), before);
}

#[test]
fn independent_plain_host_pair_binding_catalog_and_frozen_bytes() {
    let lab = make_lab(true, true);
    lab.create_host();
    lab.provision(&lab.profile, &lab.host, "first").unwrap();
    let before = lab.facts();
    let original = lab.host_value();
    let mut foreign_install = original.clone();
    foreign_install["installation"] = json!("ffffffffffffffffffffffffffffffff");
    let mut foreign_node = original.clone();
    foreign_node["nodes"] = json!({"other":original["nodes"]["worker"]});
    let other_helper = lab.root.join("other-pinned-launcher.exe");
    std::fs::copy(&lab.helper, &other_helper).unwrap();
    let mut foreign_deployment = original.clone();
    foreign_deployment["nodes"]["worker"]["launcher"]["path"] = json!(other_helper);
    let foreign_db = make_lab(true, true);
    let mut different_db = original.clone();
    different_db["database"] = json!(dunce::canonicalize(&foreign_db.db).unwrap());
    let mut nonwindows = original.clone();
    nonwindows["nodes"]["worker"]["backend"] = json!("linux-cgroup-v1");
    nonwindows["nodes"]["worker"]["cgroup_root"] = json!("/not-a-host-grant");
    for (index, value) in [
        foreign_install,
        foreign_node,
        foreign_deployment.clone(),
        different_db,
        nonwindows,
    ]
    .iter()
    .enumerate()
    {
        let path = lab.variant(&format!("foreign-{index}.json"), value);
        assert!(LaunchProfile::open_with_plain_host(&lab.profile, &path).is_err());
    }
    assert_eq!(lab.facts(), before);
    // Genuine second immutable registration; grant its scope through actual API,
    // so an all-catalog mismatch is not merely a missing scope failure.
    let alternate = lab.variant("alternate-host.json", &foreign_deployment);
    let second_profile = lab.private.join("second-profile.json");
    let second = lab
        .provision(&second_profile, &alternate, "second")
        .unwrap();
    let mut profile_value: Value =
        serde_json::from_slice(&PrivateFile::new(&lab.profile).unwrap().read().unwrap()).unwrap();
    let principal = profile_value["principal"].as_str().unwrap();
    let mut admin = Integration::open(&lab.db).unwrap();
    admin
        .allow_workflow(principal, &second[0].workflow, &second[0].revision)
        .unwrap();
    profile_value["catalog"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::to_value(&second[0]).unwrap());
    let both = lab.variant("both-profile.json", &profile_value);
    let frozen = lab.facts();
    assert!(LaunchProfile::open_with_plain_host(&both, &lab.host).is_err());
    assert_eq!(lab.facts(), frozen);
    assert_eq!(
        frozen
            .2
            .iter()
            .filter(|r| r.0 == "first")
            .collect::<Vec<_>>(),
        before.2.iter().collect::<Vec<_>>()
    );
}

#[test]
fn independent_plain_host_prerequisites_overwrite_and_private_namespace() {
    for (schema11, guard2) in [(false, false), (false, true), (true, false)] {
        let lab = make_lab(schema11, guard2);
        let facts = lab.facts();
        assert!(PlainHostFile::create(&lab.host, &lab.db, "worker", &lab.helper).is_err());
        assert!(!lab.host.exists());
        let store = Store::open_existing_integration(&lab.db).unwrap();
        assert_eq!(store.schema_version, if schema11 { 11 } else { 10 });
        assert_eq!(
            crate::integration::guard::version(&store.connection).unwrap(),
            if guard2 { 2 } else { 1 }
        );
        assert_eq!(lab.facts(), facts);
    }
    let lab = make_lab(true, true);
    lab.create_host();
    let host_hash = crate::event::digest(&PrivateFile::new(&lab.host).unwrap().read().unwrap());
    assert!(matches!(
        PlainHostFile::create(&lab.host, &lab.db, "worker", &lab.helper),
        Err(Error::Conflict)
    ));
    assert_eq!(
        crate::event::digest(&PrivateFile::new(&lab.host).unwrap().read().unwrap()),
        host_hash
    );
    lab.provision(&lab.profile, &lab.host, "once").unwrap();
    let facts = lab.facts();
    assert!(matches!(
        lab.provision(&lab.profile, &lab.host, "twice"),
        Err(Error::Conflict)
    ));
    assert_eq!(lab.facts(), facts);
    let public = lab.root.join("unprotected");
    std::fs::create_dir(&public).unwrap();
    let path = public.join("host.json");
    std::fs::write(&path, serde_json::to_vec(&lab.host_value()).unwrap()).unwrap();
    assert!(PlainHostFile::read(&path).is_err());
    assert!(
        PlainHostFile::create(&public.join("new.json"), &lab.db, "worker", &lab.helper).is_err()
    );
    assert_eq!(lab.facts(), facts);
}

#[cfg(feature = "test-hooks")]
#[test]
fn independent_plain_host_failed_profile_write_never_activates() {
    let lab = make_lab(true, true);
    lab.create_host();
    let before = lab.facts();
    super::fail_next_plain_profile_write_for_test();
    assert!(matches!(
        lab.provision(&lab.profile, &lab.host, "write_failure"),
        Err(Error::Configuration)
    ));
    assert!(!lab.profile.exists());
    let after = lab.facts();
    assert_eq!(after.0, before.0);
    assert_eq!(after.1, before.1);
    assert_eq!(after.1, 0);
    // Immutable catalog may persist; real newly created principal is disabled.
    assert_eq!(after.2.len(), 1);
    Store::with_read_only_snapshot(&lab.db, |s| {
        let counts: (i64, i64) = sql(s.connection.query_row(
            "SELECT count(*),sum(CASE WHEN enabled=0 THEN 1 ELSE 0 END) FROM integration_principals", [], |r| Ok((r.get(0)?,r.get(1)?)),
        ))?;
        assert_eq!(counts, (1, 1));
        let scopes: i64 = sql(s.connection.query_row("SELECT count(*) FROM integration_scopes", [], |r|r.get(0)))?;
        assert_eq!(scopes, 1);
        Ok(())
    }).unwrap();
}
