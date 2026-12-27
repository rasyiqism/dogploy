use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig};
use dogploy_queue::{
    cancel_stale_deployments, DeploymentJob, DeploymentQueue, DeploymentTarget, JobState,
    ProcessorFn, QueueError, QueueJobSnapshot, LOCAL_PARTITION,
};
use serde_json::json;
use tokio::sync::Notify;

fn app_job(application_id: &str, server_id: Option<&str>, tag: &str) -> DeploymentJob {
    DeploymentJob {
        server_id: server_id.map(str::to_owned),
        target: DeploymentTarget::Application {
            application_id: application_id.to_owned(),
        },
        payload: json!({ "tag": tag }),
    }
}

fn compose_job(compose_id: &str, server_id: Option<&str>, tag: &str) -> DeploymentJob {
    DeploymentJob {
        server_id: server_id.map(str::to_owned),
        target: DeploymentTarget::Compose {
            compose_id: compose_id.to_owned(),
        },
        payload: json!({ "tag": tag }),
    }
}

fn tag_of(job: &QueueJobSnapshot) -> String {
    job.data
        .payload
        .get("tag")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned()
}

struct Gate {
    started: Arc<Notify>,
    releases: Arc<Mutex<HashMap<String, Arc<Notify>>>>,
    started_order: Arc<Mutex<Vec<String>>>,
    finished_order: Arc<Mutex<Vec<String>>>,
}

impl Gate {
    fn new() -> Self {
        Self {
            started: Arc::new(Notify::new()),
            releases: Arc::new(Mutex::new(HashMap::new())),
            started_order: Arc::new(Mutex::new(Vec::new())),
            finished_order: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn processor(&self) -> ProcessorFn {
        let started = Arc::clone(&self.started);
        let releases = Arc::clone(&self.releases);
        let started_order = Arc::clone(&self.started_order);
        let finished_order = Arc::clone(&self.finished_order);
        Arc::new(move |job| {
            let started = Arc::clone(&started);
            let releases = Arc::clone(&releases);
            let started_order = Arc::clone(&started_order);
            let finished_order = Arc::clone(&finished_order);
            Box::pin(async move {
                let tag = tag_of(&job);
                let release = {
                    let mut map = releases.lock().expect("releases lock");
                    Arc::clone(map.entry(tag.clone()).or_insert_with(|| Arc::new(Notify::new())))
                };
                started_order.lock().expect("started_order lock").push(tag.clone());
                started.notify_waiters();
                release.notified().await;
                finished_order.lock().expect("finished_order lock").push(tag);
                Ok(())
            })
        })
    }

    async fn wait_for_started(&self, expected_len: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let notified = self.started.notified();
                if self.started_order.lock().expect("started_order lock").len() >= expected_len {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("timed out waiting for jobs to start");
    }

    async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    fn release(&self, tag: &str) {
        let mut map = self.releases.lock().expect("releases lock");
        let notify = Arc::clone(
            map.entry(tag.to_owned())
                .or_insert_with(|| Arc::new(Notify::new())),
        );
        notify.notify_one();
    }

    fn started_snapshot(&self) -> Vec<String> {
        self.started_order.lock().expect("started_order lock").clone()
    }

    fn finished_snapshot(&self) -> Vec<String> {
        self.finished_order.lock().expect("finished_order lock").clone()
    }
}

#[test]
fn test_partition_and_group_helpers() {
    assert_eq!(LOCAL_PARTITION, "__local__");

    let local_app = app_job("app-1", None, "t");
    assert_eq!(local_app.partition(), LOCAL_PARTITION);
    assert_eq!(local_app.group(), "application:app-1");

    let remote_compose = compose_job("cmp-7", Some("srv-9"), "t");
    assert_eq!(remote_compose.partition(), "srv-9");
    assert_eq!(remote_compose.group(), "compose:cmp-7");
}

#[tokio::test]
async fn test_same_group_serialized_fifo_even_with_concurrency_gt_1() {
    let gate = Gate::new();
    let queue = DeploymentQueue::new(Arc::new(|_| 4), gate.processor());

    let id1 = queue
        .add("deployments".into(), app_job("app-1", None, "j1"))
        .await
        .expect("enqueue j1");
    let id2 = queue
        .add("deployments".into(), app_job("app-1", None, "j2"))
        .await
        .expect("enqueue j2");
    let id3 = queue
        .add("deployments".into(), app_job("app-1", None, "j3"))
        .await
        .expect("enqueue j3");

    gate.wait_for_started(1).await;
    gate.settle().await;
    assert_eq!(gate.started_snapshot(), vec!["j1"]);

    let active = queue.get_jobs(&[JobState::Active]).await;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, id1);
    assert_eq!(active[0].state, JobState::Active);
    assert!(active[0].processed_on_ms.is_some());

    let waiting = queue.get_jobs(&[JobState::Waiting]).await;
    assert_eq!(
        waiting.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(),
        vec![id2.as_str(), id3.as_str()]
    );
    assert!(waiting.iter().all(|j| j.state == JobState::Waiting));
    assert!(waiting.iter().all(|j| j.processed_on_ms.is_none()));

    gate.release("j1");
    gate.wait_for_started(2).await;
    gate.settle().await;
    assert_eq!(gate.started_snapshot(), vec!["j1", "j2"]);

    gate.release("j2");
    gate.wait_for_started(3).await;
    gate.settle().await;
    assert_eq!(gate.started_snapshot(), vec!["j1", "j2", "j3"]);

    gate.release("j3");
    queue.close().await;
    assert_eq!(gate.finished_snapshot(), vec!["j1", "j2", "j3"]);
    assert!(queue.get_jobs(&[JobState::Waiting, JobState::Active]).await.is_empty());
}

#[tokio::test]
async fn test_different_groups_same_partition_run_concurrently_up_to_limit() {
    let gate = Gate::new();
    let queue = DeploymentQueue::new(
        Arc::new(|partition| match partition {
            LOCAL_PARTITION => 2,
            "srv-zero" => 0, // must clamp to 1
            "srv-two" => 2,
            _ => 1,
        }),
        gate.processor(),
    );

    // Same partition (local, limit=2): a1 and b1 run concurrently; a2 waits on a1's group, c1 waits on slot limit.
    queue
        .add("deployments".into(), app_job("a", None, "a1"))
        .await
        .expect("enqueue a1");
    queue
        .add("deployments".into(), app_job("a", None, "a2"))
        .await
        .expect("enqueue a2");
    queue
        .add("deployments".into(), compose_job("b", None, "b1"))
        .await
        .expect("enqueue b1");
    queue
        .add("deployments".into(), app_job("c", None, "c1"))
        .await
        .expect("enqueue c1");

    gate.wait_for_started(2).await;
    gate.settle().await;
    let started = gate.started_snapshot();
    assert_eq!(started, vec!["a1", "b1"]);

    // Completing b1 frees a slot -> c1 starts, while a2 must still wait on a1.
    gate.release("b1");
    gate.wait_for_started(3).await;
    gate.settle().await;
    assert_eq!(gate.started_snapshot(), vec!["a1", "b1", "c1"]);

    // Completing a1 frees group "application:a" -> a2 finally starts.
    gate.release("a1");
    gate.wait_for_started(4).await;
    assert_eq!(gate.started_snapshot(), vec!["a1", "b1", "c1", "a2"]);

    // Separate partition "srv-zero" clamps 0 -> 1 instead of deadlocking.
    queue
        .add("deployments".into(), app_job("z1", Some("srv-zero"), "z1"))
        .await
        .expect("enqueue z1");
    queue
        .add("deployments".into(), app_job("z2", Some("srv-zero"), "z2"))
        .await
        .expect("enqueue z2");
    gate.wait_for_started(5).await;
    gate.settle().await;
    assert!(gate.started_snapshot().contains(&"z1".to_owned()));
    assert!(!gate.started_snapshot().contains(&"z2".to_owned()));

    // Separate partition "srv-two" runs independently from local and srv-zero.
    queue
        .add("deployments".into(), app_job("a", Some("srv-two"), "s2-a1"))
        .await
        .expect("enqueue s2-a1");
    queue
        .add("deployments".into(), app_job("b", Some("srv-two"), "s2-b1"))
        .await
        .expect("enqueue s2-b1");
    gate.wait_for_started(7).await;

    gate.release("z1");
    gate.wait_for_started(8).await;
    for tag in ["c1", "a2", "z2", "s2-a1", "s2-b1"] {
        gate.release(tag);
    }
    queue.close().await;
    assert_eq!(gate.finished_snapshot().len(), 8);
}

#[tokio::test]
async fn test_remove_waiting_does_not_affect_active_sibling() {
    let gate = Gate::new();
    let queue = DeploymentQueue::new(Arc::new(|_| 2), gate.processor());

    queue
        .add("deployments".into(), app_job("app-1", None, "active-sibling"))
        .await
        .expect("enqueue active");
    queue
        .add("deployments".into(), app_job("app-1", None, "cancel-sibling"))
        .await
        .expect("enqueue cancel");
    queue
        .add("deployments".into(), app_job("app-1", None, "keep-sibling"))
        .await
        .expect("enqueue keep");

    gate.wait_for_started(1).await;

    // Remove only the waiting sibling marked "cancel-sibling".
    let removed = queue
        .remove_waiting(|job| job.payload.get("tag").and_then(|v| v.as_str()) == Some("cancel-sibling"))
        .await;
    assert_eq!(removed, 1);

    // Even matching by the active sibling's application_id removes only waiting jobs.
    let removed_by_app = queue
        .remove_waiting(|job| {
            matches!(&job.target, DeploymentTarget::Application { application_id } if application_id == "app-1")
                && job.payload.get("tag").and_then(|v| v.as_str()) != Some("keep-sibling")
        })
        .await;
    assert_eq!(removed_by_app, 0);

    let active = queue.get_jobs(&[JobState::Active]).await;
    assert_eq!(active.len(), 1);
    assert_eq!(tag_of(&active[0]), "active-sibling");

    let waiting = queue.get_jobs(&[JobState::Waiting]).await;
    assert_eq!(waiting.len(), 1);
    assert_eq!(tag_of(&waiting[0]), "keep-sibling");

    gate.release("active-sibling");
    gate.wait_for_started(2).await;
    gate.release("keep-sibling");
    queue.close().await;

    assert_eq!(gate.started_snapshot(), vec!["active-sibling", "keep-sibling"]);
    assert_eq!(gate.finished_snapshot(), vec!["active-sibling", "keep-sibling"]);
}

#[tokio::test]
async fn test_clear_waiting_and_graceful_close() {
    let gate = Gate::new();
    let queue = DeploymentQueue::new(Arc::new(|_| 1), gate.processor());

    queue
        .add("deployments".into(), app_job("a", None, "a1"))
        .await
        .expect("enqueue a1");
    queue
        .add("deployments".into(), app_job("b", None, "b1"))
        .await
        .expect("enqueue b1");
    queue
        .add("deployments".into(), compose_job("c", None, "c1"))
        .await
        .expect("enqueue c1");

    gate.wait_for_started(1).await;
    let cleared = queue.clear_waiting().await;
    assert_eq!(cleared, 2);
    assert!(queue.get_jobs(&[JobState::Waiting]).await.is_empty());
    assert_eq!(queue.get_jobs(&[JobState::Active]).await.len(), 1);

    // Queue another waiting job before close(); it must not start after close() begins.
    queue
        .add("deployments".into(), app_job("a", None, "a2"))
        .await
        .expect("enqueue a2");

    let close_queue = queue.clone();
    let closed_flag = Arc::new(AtomicUsize::new(0));
    let closed_flag_task = Arc::clone(&closed_flag);
    let close_handle = tokio::spawn(async move {
        close_queue.close().await;
        closed_flag_task.store(1, Ordering::SeqCst);
    });

    gate.settle().await;
    // Close must wait for active job a1.
    assert_eq!(closed_flag.load(Ordering::SeqCst), 0);

    // Subsequent add() must fail with QueueError::Closed.
    let err = queue
        .add("deployments".into(), app_job("d", None, "d1"))
        .await
        .expect_err("add after close must fail");
    assert_eq!(err, QueueError::Closed);

    gate.release("a1");
    tokio::time::timeout(Duration::from_secs(2), close_handle)
        .await
        .expect("close timed out")
        .expect("close task join");

    assert_eq!(closed_flag.load(Ordering::SeqCst), 1);
    assert_eq!(gate.started_snapshot(), vec!["a1"]);
    assert_eq!(gate.finished_snapshot(), vec!["a1"]);
    assert!(queue.get_jobs(&[JobState::Active]).await.is_empty());
    // Calling close() again on an idle closed queue returns immediately.
    queue.close().await;
}

#[tokio::test]
async fn test_error_and_panic_do_not_stall_group_or_partition() {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_proc = Arc::clone(&seen);
    let processor: ProcessorFn = Arc::new(move |job| {
        let tag = tag_of(&job);
        seen_proc.lock().expect("seen lock").push(tag.clone());
        if tag == "sync-panic" {
            panic!("sync boom");
        }
        Box::pin(async move {
            match tag.as_str() {
                "err" => Err("async err".to_owned()),
                "async-panic" => panic!("async boom"),
                _ => Ok(()),
            }
        })
    });

    let queue = DeploymentQueue::new(Arc::new(|_| 1), processor);
    for tag in ["err", "async-panic", "sync-panic", "ok"] {
        queue
            .add("deployments".into(), app_job("flaky", None, tag))
            .await
            .expect("enqueue flaky job");
    }

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if seen.lock().expect("seen lock").len() == 4
                && queue
                    .get_jobs(&[JobState::Waiting, JobState::Active])
                    .await
                    .is_empty()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("timed out waiting for flaky jobs to drain");

    queue.close().await;
    assert_eq!(
        *seen.lock().expect("seen lock"),
        vec!["err", "async-panic", "sync-panic", "ok"]
    );
}

fn upstream_migrations_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../migrations-upstream")
}

fn replace_database_in_url(base_url: &str, db_name: &str) -> String {
    let (without_query, query) = match base_url.split_once('?') {
        Some((prefix, q)) => (prefix, Some(q)),
        None => (base_url, None),
    };
    let Some((authority_and_scheme, _current_db)) = without_query.rsplit_once('/') else {
        panic!("TEST_DATABASE_URL must contain a database path: {base_url}");
    };
    match query {
        Some(q) => format!("{authority_and_scheme}/{db_name}?{q}"),
        None => format!("{authority_and_scheme}/{db_name}"),
    }
}

#[tokio::test]
async fn test_cancel_stale_deployments_only_updates_running_rows() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL").map(|v| v.trim().to_owned()) else {
        eprintln!("skipping recovery Postgres test: TEST_DATABASE_URL is not set");
        return;
    };
    if admin_url.is_empty() {
        eprintln!("skipping recovery Postgres test: TEST_DATABASE_URL is empty");
        return;
    }

    let admin_pool = connect_pool(&DbConfig {
        database_url: admin_url.clone(),
        min_connections: 1,
        max_connections: 2,
        allow_schema_mismatch: false,
    })
    .await
    .expect("connect to TEST_DATABASE_URL");

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let db_name = format!("dogploy_queue_test_{}_{}", std::process::id(), nanos);

    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("create temporary test database");

    let db_url = replace_database_in_url(&admin_url, &db_name);
    let pool = connect_pool(&DbConfig {
        database_url: db_url,
        min_connections: 1,
        max_connections: 4,
        allow_schema_mismatch: false,
    })
    .await
    .expect("connect to temporary test database");

    let migrations =
        load_journal_migrations(&upstream_migrations_dir()).expect("load upstream migrations");
    apply_migrations(&pool, &migrations, false)
        .await
        .expect("apply upstream migrations");

    // Seed user -> organization -> project -> environment -> application, compose, preview_deployments,
    // and schedules so we verify upstream cancel-deployments.ts semantics end-to-end.
    sqlx::query(
        r#"INSERT INTO "user" ("id", "email", "email_verified", "createdAt", "updated_at")
           VALUES ('user-1', 'queue-test@example.com', true, now(), now())"#,
    )
    .execute(&pool)
    .await
    .expect("insert user");

    sqlx::query(
        r#"INSERT INTO "organization" ("id", "name", "created_at", "owner_id") VALUES ('org-1', 'Test Org', now(), 'user-1')"#,
    )
    .execute(&pool)
    .await
    .expect("insert org");

    sqlx::query(
        r#"INSERT INTO "project" ("projectId", "name", "createdAt", "organizationId")
           VALUES ('proj-1', 'Test Project', '2026-01-01T00:00:00.000Z', 'org-1')"#,
    )
    .execute(&pool)
    .await
    .expect("insert project");

    sqlx::query(
        r#"INSERT INTO "environment" ("environmentId", "name", "createdAt", "projectId")
           VALUES ('env-1', 'production', '2026-01-01T00:00:00.000Z', 'proj-1')"#,
    )
    .execute(&pool)
    .await
    .expect("insert environment");

    sqlx::query(
        r#"INSERT INTO "application" ("applicationId", "name", "appName", "createdAt", "environmentId", "applicationStatus")
           VALUES
             ('app-run', 'App Run', 'app-run', '2026-01-01T00:00:00.000Z', 'env-1', 'running'::"applicationStatus"),
             ('app-done', 'App Done', 'app-done', '2026-01-01T00:00:00.000Z', 'env-1', 'done'::"applicationStatus")"#,
    )
    .execute(&pool)
    .await
    .expect("insert applications");

    sqlx::query(
        r#"INSERT INTO "compose" ("composeId", "name", "appName", "createdAt", "environmentId", "composeStatus")
           VALUES
             ('cmp-run', 'Compose Run', 'cmp-run', '2026-01-01T00:00:00.000Z', 'env-1', 'running'::"applicationStatus"),
             ('cmp-err', 'Compose Err', 'cmp-err', '2026-01-01T00:00:00.000Z', 'env-1', 'error'::"applicationStatus")"#,
    )
    .execute(&pool)
    .await
    .expect("insert compose");

    sqlx::query(
        r#"INSERT INTO "preview_deployments"
           ("previewDeploymentId", "branch", "pullRequestId", "pullRequestNumber", "pullRequestURL",
            "pullRequestTitle", "createdAt", "appName", "previewStatus", "applicationId")
           VALUES
             ('prev-run', 'feat-1', 'pr-1', '1', 'https://example.com/1', 'PR 1', '2026-01-01T00:00:00.000Z', 'prev-1', 'running'::"applicationStatus", 'app-run'),
             ('prev-done', 'feat-2', 'pr-2', '2', 'https://example.com/2', 'PR 2', '2026-01-01T00:00:00.000Z', 'prev-2', 'done'::"applicationStatus", 'app-done')"#,
    )
    .execute(&pool)
    .await
    .expect("insert preview deployments");

    sqlx::query(
        r#"INSERT INTO "schedule"
           ("scheduleId", "name", "cronExpression", "appName", "command", "scheduleType", "createdAt", "organizationId")
           VALUES
             ('sched-dokploy', 'Dokploy Job', '0 * * * *', 'sched-dokploy', 'echo hi', 'dokploy-server'::"scheduleType", '2026-01-01T00:00:00.000Z', 'org-1'),
             ('sched-app', 'App Job', '0 * * * *', 'sched-app', 'echo hi', 'application'::"scheduleType", '2026-01-01T00:00:00.000Z', 'org-1')"#,
    )
    .execute(&pool)
    .await
    .expect("insert schedules");

    type SeedDeployment<'a> = (
        &'a str,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
    );
    let rows: [SeedDeployment<'_>; 7] = [
        ("dep-run-1", Some("running"), None, None, None, Some("app-done"), None),
        ("dep-run-sched-ok", Some("running"), None, None, Some("sched-dokploy"), None, Some("cmp-err")),
        ("dep-run-sched-skip", Some("running"), None, None, Some("sched-app"), None, None),
        ("dep-done", Some("done"), None, Some("2026-01-01T00:00:00.000Z"), None, None, None),
        ("dep-err", Some("error"), Some("build failed"), Some("2026-01-02T00:00:00.000Z"), None, None, None),
        ("dep-cancel", Some("cancelled"), Some("manual cancel"), Some("2026-01-03T00:00:00.000Z"), None, None, None),
        ("dep-null", None, None, None, None, None, None),
    ];

    for (id, status, err_msg, finished_at, schedule_id, app_id, compose_id) in rows {
        sqlx::query(
            r#"INSERT INTO "deployment"
               ("deploymentId", "title", "status", "logPath", "createdAt", "errorMessage", "finishedAt",
                "scheduleId", "applicationId", "composeId")
               VALUES ($1, $2, $3::"deploymentStatus", $4, $5, $6, $7, $8, $9, $10)"#,
        )
        .bind(id)
        .bind(format!("Deploy {id}"))
        .bind(status)
        .bind(format!("/logs/{id}.log"))
        .bind("2026-01-01T00:00:00.000Z")
        .bind(err_msg)
        .bind(finished_at)
        .bind(schedule_id)
        .bind(app_id)
        .bind(compose_id)
        .execute(&pool)
        .await
        .expect("insert deployment row");
    }

    let updated = cancel_stale_deployments(&pool)
        .await
        .expect("cancel stale deployments");
    assert_eq!(updated, 2);

    type DeploymentState = (Option<String>, Option<String>, Option<String>);
    type DeploymentRow = (String, Option<String>, Option<String>, Option<String>);

    let fetched: Vec<DeploymentRow> = sqlx::query_as(
        r#"SELECT "deploymentId", "status"::text, "errorMessage", "finishedAt"
           FROM "deployment"
           ORDER BY "deploymentId""#,
    )
    .fetch_all(&pool)
    .await
    .expect("fetch deployment rows");

    let by_id: HashMap<String, DeploymentState> = fetched
        .into_iter()
        .map(|(id, status, err, fin)| (id, (status, err, fin)))
        .collect();

    for id in ["dep-run-1", "dep-run-sched-ok"] {
        let (status, err, fin) = &by_id[id];
        assert_eq!(status.as_deref(), Some("cancelled"));
        assert_eq!(*err, None);
        assert_eq!(*fin, None);
    }

    assert_eq!(by_id["dep-run-sched-skip"].0.as_deref(), Some("running"));

    assert_eq!(
        by_id["dep-done"],
        (
            Some("done".into()),
            None,
            Some("2026-01-01T00:00:00.000Z".into()),
        )
    );
    assert_eq!(
        by_id["dep-err"],
        (
            Some("error".into()),
            Some("build failed".into()),
            Some("2026-01-02T00:00:00.000Z".into()),
        )
    );
    assert_eq!(
        by_id["dep-cancel"],
        (
            Some("cancelled".into()),
            Some("manual cancel".into()),
            Some("2026-01-03T00:00:00.000Z".into()),
        )
    );
    assert_eq!(by_id["dep-null"], (None, None, None));

    let app_statuses: Vec<(String, String)> = sqlx::query_as(
        r#"SELECT "applicationId", "applicationStatus"::text FROM "application" ORDER BY "applicationId""#,
    )
    .fetch_all(&pool)
    .await
    .expect("fetch app statuses");
    assert_eq!(
        app_statuses,
        vec![
            ("app-done".to_owned(), "idle".to_owned()),
            ("app-run".to_owned(), "idle".to_owned()),
        ]
    );

    let cmp_statuses: Vec<(String, String)> = sqlx::query_as(
        r#"SELECT "composeId", "composeStatus"::text FROM "compose" ORDER BY "composeId""#,
    )
    .fetch_all(&pool)
    .await
    .expect("fetch compose statuses");
    assert_eq!(
        cmp_statuses,
        vec![
            ("cmp-err".to_owned(), "idle".to_owned()),
            ("cmp-run".to_owned(), "idle".to_owned()),
        ]
    );

    let prev_statuses: Vec<(String, String)> = sqlx::query_as(
        r#"SELECT "previewDeploymentId", "previewStatus"::text FROM "preview_deployments" ORDER BY "previewDeploymentId""#,
    )
    .fetch_all(&pool)
    .await
    .expect("fetch preview statuses");
    assert_eq!(
        prev_statuses,
        vec![
            ("prev-done".to_owned(), "done".to_owned()),
            ("prev-run".to_owned(), "idle".to_owned()),
        ]
    );

    // Running recovery a second time is idempotent.
    assert_eq!(
        cancel_stale_deployments(&pool).await.expect("second recovery run"),
        0
    );

    pool.close().await;
    sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)"#))
        .execute(&admin_pool)
        .await
        .ok();
    admin_pool.close().await;
}
