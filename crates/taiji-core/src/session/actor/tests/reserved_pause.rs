// Seed a previously materialized media row. The original failure only appeared
// after restoring a waiting job, when the actor and writer had separate copies.
async fn reserved_media_fixture(
    dir: &std::path::Path,
    state: TaskPhase,
) -> (Gid, PersistHandle, tokio::task::JoinHandle<()>) {
    let (writer, join) = ok(
        PersistWriter::spawn(dir.join("session.sqlite3")).await,
        "writer",
    );
    let gid = Gid::from_u64(42);
    let row = taiji_store::persist::MediaTaskRow {
        gid: gid.to_string(),
        kind: "hls".into(),
        manifest_url: "http://127.0.0.1:1/index.m3u8".into(),
        state: state.as_v1_str().into(),
        phase_detail_json: Some(r#"{"phase":"downloading"}"#.into()),
        variant_json: None,
        selector_json: None,
        output_name: None,
        bridge_json: None,
        staging_dir: dir.join("staging").display().to_string(),
        output_path: dir.display().to_string(),
        manifest_norm_digest: vec![42],
        total_done: 1234,
        config_json: "{}".into(),
        error_code: None,
        error_msg: None,
        created_at: 1,
        updated_at: 1,
    };
    ok(writer.upsert_media_task(row).await, "seed media");
    (gid, writer, join)
}

#[tokio::test]
async fn reserved_media_pause_survives_restart_at_ack() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let (gid, writer, writer_join) = reserved_media_fixture(dir.path(), TaskPhase::Queued).await;
    let mut options = SessionOptions {
        global: GlobalOptions {
            dir: dir.path().into(),
            motrix_startup_hold: true,
            ..Default::default()
        },
    };
    let (handle, actor) = SessionActor::spawn_with_persist(options.clone(), Some(writer.clone()));
    let key = gid.to_string();
    assert_eq!(
        gid_of(&call(&handle, SessionCommand::Pause { gid: key.clone() }).await),
        gid
    );
    let row = ok(writer.load_media_task(&key).await, "load")
        .unwrap_or_else(|| panic!("missing media row"));
    assert_eq!(row.state, TaskPhase::Paused.as_v1_str());
    assert_eq!(row.total_done, 1234);
    assert!(row.phase_detail_json.is_some());
    let snapshot = dir.path().join("after-ack.sqlite3");
    {
        let conn = ok(
            rusqlite::Connection::open(dir.path().join("session.sqlite3")),
            "open",
        );
        ok(
            conn.execute("VACUUM INTO ?1", params![snapshot.display().to_string()]),
            "snapshot",
        );
    }
    handle.shutdown().await;
    ok(actor.await, "shutdown");
    drop(writer);
    ok(writer_join.await, "close writer");

    options.global.motrix_startup_hold = false;
    let (writer, writer_join) = ok(PersistWriter::spawn(snapshot).await, "restore");
    let (handle, actor) = SessionActor::spawn_with_persist(options, Some(writer));
    assert_eq!(tell_status_status(&handle, gid).await, StatusKind::Paused);
    assert_eq!(num_active(&handle).await, 0);
    handle.shutdown().await;
    ok(actor.await, "shutdown");
    ok(writer_join.await, "close writer");
}

#[tokio::test]
async fn reserved_pause_and_resume_report_write_failures_per_task() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let (gid, writer, writer_join) = reserved_media_fixture(dir.path(), TaskPhase::Queued).await;
    let options = SessionOptions {
        global: GlobalOptions {
            dir: dir.path().into(),
            max_concurrent_downloads: 0,
            ..Default::default()
        },
    };
    let (handle, actor) = SessionActor::spawn_with_persist(options, Some(writer.clone()));
    let http = gid_of(
        &call(
            &handle,
            SessionCommand::AddUri {
                uris: vec!["http://127.0.0.1:1/wait.bin".into()],
                options: BTreeMap::new(),
                position: None,
            },
        )
        .await,
    );
    let conn = ok(
        rusqlite::Connection::open(dir.path().join("session.sqlite3")),
        "open",
    );
    for (blocked, other, table) in [(gid, http, "media_task"), (http, gid, "http_task")] {
        let key = blocked.to_string();
        let row_state = || {
            ok(
                conn.query_row(
                    &format!("SELECT state FROM {table} WHERE gid=?1"),
                    [&key],
                    |r| r.get::<_, String>(0),
                ),
                "row state",
            )
        };
        let inject = || {
            ok(conn.execute_batch(&format!(
            "CREATE TRIGGER reject_intent BEFORE UPDATE OF state ON {table} BEGIN SELECT RAISE(ABORT, 'intent rejected'); END;"
        )), "inject fault")
        };
        let clear = || {
            ok(
                conn.execute_batch("DROP TRIGGER reject_intent"),
                "clear fault",
            )
        };
        inject();
        for cmd in [
            SessionCommand::Pause { gid: key.clone() },
            SessionCommand::ForcePauseAll,
        ] {
            let result = call(&handle, cmd).await;
            assert!(
                matches!(result, Err(SessionError::Failed { ref message }) if message.contains("intent rejected")),
                "{result:?}"
            );
            assert_eq!(
                tell_status_status(&handle, blocked).await,
                StatusKind::Waiting
            );
            assert_eq!(row_state(), TaskPhase::Queued.as_v1_str());
        }
        assert_eq!(tell_status_status(&handle, other).await, StatusKind::Paused);
        clear();
        ok(call(&handle, SessionCommand::PauseAll).await, "retry pause");
        assert_eq!(row_state(), TaskPhase::Paused.as_v1_str());
        inject();
        for cmd in [
            SessionCommand::Unpause { gid: key.clone() },
            SessionCommand::UnpauseAll,
        ] {
            let result = call(&handle, cmd).await;
            assert!(
                matches!(result, Err(SessionError::Failed { ref message }) if message.contains("intent rejected")),
                "{result:?}"
            );
            assert_eq!(
                tell_status_status(&handle, blocked).await,
                StatusKind::Paused
            );
            assert_eq!(row_state(), TaskPhase::Paused.as_v1_str());
        }
        assert_eq!(
            tell_status_status(&handle, other).await,
            StatusKind::Waiting
        );
        clear();
        ok(
            call(&handle, SessionCommand::UnpauseAll).await,
            "retry unpause",
        );
        assert_eq!(row_state(), TaskPhase::Queued.as_v1_str());
    }
    let row = ok(writer.load_media_task(&gid.to_string()).await, "load")
        .unwrap_or_else(|| panic!("missing media row"));
    assert_eq!(row.total_done, 1234);
    assert_eq!(row.phase_detail_json, None);
    handle.shutdown().await;
    ok(actor.await, "shutdown");
    drop(writer);
    ok(writer_join.await, "close writer");
}

#[tokio::test]
async fn shutdown_honors_the_last_intent_of_a_stopping_seed() {
    for remove in [false, true] {
        let dir = ok(tempfile::tempdir(), "tempdir");
        let (writer, writer_join) = ok(
            PersistWriter::spawn(dir.path().join("session.sqlite3")).await,
            "writer",
        );
        let (handle, actor) =
            SessionActor::spawn_with_persist(SessionOptions::default(), Some(writer.clone()));
        let content = seed_content();
        let tracker = loopback_tracker(mini_seeder(content.clone()).await).await;
        let torrent =
            downloadable_v1_torrent(&content, &format!("http://{tracker}/announce"), "seed.bin");
        let gid = gid_of(&call(&handle, torrent_cmd(torrent, dir.path())).await);
        wait_until(async || global_stat(&handle).await.num_seeding == 1).await;

        // Deliver Ended only after the shutdown routine owns the session.
        let held = ok(
            handle.notices.reserve_many(EVENT_CHANNEL_CAPACITY).await,
            "hold teardown",
        );
        let key = gid.to_string();
        ok(
            call(&handle, SessionCommand::Pause { gid: key.clone() }).await,
            "pause",
        );
        if remove {
            ok(
                call(&handle, SessionCommand::Remove { gid: key.clone() }).await,
                "remove",
            );
        } else {
            ok(
                call(&handle, SessionCommand::UnpauseAll).await,
                "revoke pause",
            );
        }
        handle.shutdown().await;
        drop(held);
        ok(actor.await, "shutdown");
        let rows = ok(writer.load_torrents_at_startup().await, "recovery rows");
        if remove {
            assert!(rows.is_empty());
        } else {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].row.state, TaskPhase::Queued.as_v1_str());
        }
        drop(writer);
        ok(writer_join.await, "close writer");
    }
}
