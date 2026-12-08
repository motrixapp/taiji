// Check public commands at pool boundaries with a real actor and SQLite writer.
#[tokio::test]
async fn pool_commands_pause_and_resume_both_seed_residences() {
    for pause in [SessionCommand::PauseAll, SessionCommand::ForcePauseAll] {
        let dir = ok(tempfile::tempdir(), "tempdir");
        let db = dir.path().join("session.sqlite3");
        let (writer, writer_join) = ok(PersistWriter::spawn(db.clone()).await, "writer");
        let options = SessionOptions {
            global: GlobalOptions {
                dir: dir.path().into(),
                max_concurrent_downloads: 1,
                max_concurrent_seeds: 1,
                ..Default::default()
            },
        };
        let restart = matches!(pause, SessionCommand::ForcePauseAll);
        let (handle, actor) =
            SessionActor::spawn_with_persist(options.clone(), Some(writer.clone()));
        let mut seeds = Vec::new();
        for n in 0..2 {
            let content = seed_content_n(n);
            let tracker = loopback_tracker(mini_seeder(content.clone()).await).await;
            let bytes = downloadable_v1_torrent(
                &content,
                &format!("http://{tracker}/announce"),
                &format!("seed-{n}.bin"),
            );
            seeds.push(gid_of(&call(&handle, torrent_cmd(bytes, dir.path())).await));
        }
        wait_until(async || {
            let stat = global_stat(&handle).await;
            stat.num_seeding == 1
                && stat.num_active == 0
                && waiting_views(&handle)
                    .await
                    .iter()
                    .any(|s| s.status == StatusKind::Seeding)
        })
        .await;
        ok(call(&handle, pause).await, "pause all seeds");
        for gid in &seeds {
            assert_eq!(
                read_row_state(&db, &gid.to_string()),
                TaskPhase::Paused.as_v1_str(),
                "pause acknowledgement for {gid}"
            );
        }
        wait_until(async || {
            waiting_views(&handle)
                .await
                .iter()
                .filter(|s| s.status == StatusKind::Paused)
                .count()
                == 2
        })
        .await;

        let (handle, actor) = if restart {
            handle.shutdown().await;
            ok(actor.await, "stop paused session");
            SessionActor::spawn_with_persist(options, Some(writer.clone()))
        } else {
            (handle, actor)
        };
        // Neither seed may have to wait for a download slot on bulk resume.
        let origin = spawn_mock_origin(Arc::new(vec![4; 1024]), true, true, true).await;
        gid_of(
            &call(
                &handle,
                SessionCommand::AddUri {
                    uris: vec![origin.url("hold.bin")],
                    options: BTreeMap::new(),
                    position: None,
                },
            )
            .await,
        );
        ok(
            call(&handle, SessionCommand::UnpauseAll).await,
            "resume all seeds",
        );
        let stat = global_stat(&handle).await;
        assert_eq!((stat.num_active, stat.num_seeding), (1, 1));
        assert_eq!(
            waiting_views(&handle)
                .await
                .iter()
                .filter(|s| s.status == StatusKind::Seeding)
                .count(),
            1
        );
        handle.shutdown().await;
        ok(actor.await, "shutdown");
        drop(writer);
        ok(writer_join.await, "close writer");
    }
}

#[tokio::test]
async fn pool_commands_http_remove_during_shutdown_deletes_restart_row() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let (writer, writer_join) = ok(
        PersistWriter::spawn(dir.path().join("session.sqlite3")).await,
        "writer",
    );
    let (handle, actor) = SessionActor::spawn_with_persist(
        SessionOptions {
            global: GlobalOptions {
                dir: dir.path().into(),
                ..Default::default()
            },
        },
        Some(writer.clone()),
    );
    let origin = spawn_mock_origin(Arc::new(vec![1; 1024]), true, true, true).await;
    let gid = gid_of(
        &call(
            &handle,
            SessionCommand::AddUri {
                uris: vec![origin.url("pending.bin")],
                options: BTreeMap::new(),
                position: None,
            },
        )
        .await,
    )
    .to_string();
    assert!(ok(writer.load_http_task(&gid).await, "initial row").is_some());
    let held = ok(
        handle.notices.reserve_many(EVENT_CHANNEL_CAPACITY).await,
        "hold teardown",
    );
    ok(
        call(&handle, SessionCommand::Remove { gid: gid.clone() }).await,
        "remove",
    );
    handle.shutdown().await;
    drop(held);
    ok(actor.await, "shutdown");
    assert!(
        ok(writer.load_http_task(&gid).await, "restart row").is_none(),
        "a removed task must not survive shutdown"
    );
    drop(writer);
    ok(writer_join.await, "close writer");
}

#[tokio::test]
async fn pool_commands_pause_after_publication_cannot_requeue_a_completed_file() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let (writer, writer_join) = ok(
        PersistWriter::spawn(dir.path().join("session.sqlite3")).await,
        "writer",
    );
    let (session, actor) = SessionActor::spawn_with_persist(
        SessionOptions {
            global: GlobalOptions {
                dir: dir.path().into(),
                ..Default::default()
            },
        },
        Some(writer.clone()),
    );
    let origin = spawn_mock_origin(Arc::new(vec![8; 1024]), true, true, false).await;
    let gid = gid_of(
        &call(
            &session,
            SessionCommand::AddUri {
                uris: vec![origin.url("ready.bin")],
                options: BTreeMap::from([("http-host-finalize".into(), "true".into())]),
                position: None,
            },
        )
        .await,
    );
    let key = gid.to_string();
    wait_until(async || matches!(call(&session, SessionCommand::GetHttpOutput { gid: key.clone() }).await, Ok(CommandReply::HttpOutput(o)) if o.phase == crate::session::view::HttpOutputPhase::Ready)).await;
    let held = ok(
        session.notices.reserve_many(EVENT_CHANNEL_CAPACITY).await,
        "hold Ended",
    );
    ok(
        call(
            &session,
            SessionCommand::FinalizeHttp {
                gid: key.clone(),
                action: "publish".into(),
                path: None,
            },
        )
        .await,
        "publish",
    );
    wait_until(async || {
        ok(writer.load_http_task(&key).await, "load")
            .is_some_and(|s| s.row.state == TaskPhase::Done.as_v1_str())
    })
    .await;
    ok(
        call(&session, SessionCommand::Pause { gid: key.clone() }).await,
        "pause before Ended",
    );
    drop(held);
    wait_until(async || {
        global_stat(&session).await.num_active == 0
            && !active_gids_of(&session).await.contains(&gid)
    })
    .await;
    assert_eq!(
        tell_status_status(&session, gid).await,
        StatusKind::Complete
    );
    assert!(waiting_views(&session).await.is_empty());
    session.shutdown().await;
    ok(actor.await, "shutdown");
    drop(writer);
    ok(writer_join.await, "writer");
}

#[tokio::test]
async fn pool_commands_rejected_waiting_delete_can_be_retried() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let db = dir.path().join("session.sqlite3");
    let (media, writer, writer_join) = reserved_media_fixture(dir.path(), TaskPhase::Queued).await;
    let (session, actor) = SessionActor::spawn_with_persist(
        SessionOptions {
            global: GlobalOptions {
                dir: dir.path().into(),
                max_concurrent_downloads: 0,
                ..Default::default()
            },
        },
        Some(writer.clone()),
    );
    let http = gid_of(
        &call(
            &session,
            SessionCommand::AddUri {
                uris: vec!["http://127.0.0.1:1/wait.bin".into()],
                options: BTreeMap::new(),
                position: None,
            },
        )
        .await,
    );
    let torrent = gid_of(
        &call(
            &session,
            torrent_cmd(
                build_v2_torrent(&vec![8; 128 * 1024], &dead_tracker()),
                dir.path(),
            ),
        )
        .await,
    );
    let conn = ok(rusqlite::Connection::open(&db), "open fixture");
    for (table, gid) in [
        ("torrent", torrent),
        ("http_task", http),
        ("media_task", media),
    ] {
        let key = gid.to_string();
        ok(conn.execute_batch(&format!("CREATE TRIGGER reject_delete BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT,'delete rejected'); END;")),"inject");
        for command in [
            SessionCommand::Remove { gid: key.clone() },
            SessionCommand::ForceRemove { gid: key.clone() },
        ] {
            let reply = call(&session, command).await;
            assert!(
                matches!(reply, Err(SessionError::Failed{ ref message }) if message.contains("delete rejected")),
                "{reply:?}"
            );
            assert_eq!(tell_status_status(&session, gid).await, StatusKind::Waiting);
        }
        ok(
            conn.execute_batch("DROP TRIGGER reject_delete"),
            "clear fault",
        );
        ok(
            call(&session, SessionCommand::Remove { gid: key.clone() }).await,
            "retry",
        );
        let count: i64 = ok(
            conn.query_row(
                &format!("SELECT count(*) FROM {table} WHERE gid=?1"),
                [key],
                |r| r.get(0),
            ),
            "row count",
        );
        assert_eq!(count, 0);
    }
    session.shutdown().await;
    ok(actor.await, "shutdown");
    drop(writer);
    ok(writer_join.await, "writer");
}

#[tokio::test]
async fn pool_commands_invalid_fetched_torrent_is_a_durable_error() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let db = dir.path().join("session.sqlite3");
    let (writer, writer_join) = ok(PersistWriter::spawn(db.clone()).await, "writer");
    let (session, actor) = SessionActor::spawn_with_persist(
        SessionOptions {
            global: GlobalOptions {
                dir: dir.path().into(),
                ..Default::default()
            },
        },
        Some(writer.clone()),
    );
    let origin = spawn_mock_origin(Arc::new(b"not a torrent".to_vec()), true, true, false).await;
    let gid = gid_of(
        &call(
            &session,
            SessionCommand::AddUri {
                uris: vec![origin.url("bad.torrent")],
                options: BTreeMap::new(),
                position: None,
            },
        )
        .await,
    );
    wait_until(async || tell_status_status(&session, gid).await == StatusKind::Error).await;
    assert_eq!(
        read_row_state(&db, &gid.to_string()),
        TaskPhase::Error.as_v1_str()
    );
    assert!(ok(writer.load_torrents_at_startup().await, "restart rows").is_empty());
    session.shutdown().await;
    ok(actor.await, "shutdown");
    drop(writer);
    ok(writer_join.await, "writer");
}

#[tokio::test]
async fn pool_commands_active_remove_requires_commit_and_cannot_be_resurrected_by_a_late_snapshot()
{
    let dir = ok(tempfile::tempdir(), "tempdir");
    let db = dir.path().join("session.sqlite3");
    let (writer, writer_join) = ok(PersistWriter::spawn(db.clone()).await, "writer");
    let (session, actor) = SessionActor::spawn_with_persist(
        SessionOptions {
            global: GlobalOptions {
                dir: dir.path().into(),
                ..Default::default()
            },
        },
        Some(writer.clone()),
    );
    let origin = spawn_mock_origin(Arc::new(vec![9; 2048]), true, true, true).await;
    let gid = gid_of(
        &call(
            &session,
            SessionCommand::AddUri {
                uris: vec![origin.url("busy.bin")],
                options: BTreeMap::new(),
                position: None,
            },
        )
        .await,
    );
    let key = gid.to_string();
    let conn = ok(rusqlite::Connection::open(&db), "open");
    ok(conn.execute_batch("CREATE TRIGGER reject_delete BEFORE DELETE ON http_task BEGIN SELECT RAISE(ABORT,'delete rejected'); END;"),"inject");
    for command in [
        SessionCommand::Remove { gid: key.clone() },
        SessionCommand::ForceRemove { gid: key.clone() },
    ] {
        let reply = call(&session, command).await;
        assert!(
            matches!(reply,Err(SessionError::Failed{ref message}) if message.contains("delete rejected")),
            "{reply:?}"
        );
        assert_eq!(tell_status_status(&session, gid).await, StatusKind::Active);
    }
    ok(
        conn.execute_batch("DROP TRIGGER reject_delete"),
        "clear fault",
    );
    let old = ok(writer.load_http_task(&key).await, "old checkpoint")
        .unwrap_or_else(|| panic!("missing active row"))
        .row;
    let held = ok(
        session.notices.reserve_many(EVENT_CHANNEL_CAPACITY).await,
        "hold Ended",
    );
    ok(
        call(&session, SessionCommand::Remove { gid: key.clone() }).await,
        "retry active remove",
    );
    // Both driver checkpoints and a session mirror share the same writer. A
    // completed removal must reject a write even before Ended reaches the actor.
    assert!(matches!(
        writer.upsert_http_task(old).await,
        Err(taiji_store::error::StoreError::TaskWriterRetired)
    ));
    ok(
        call(&session, SessionCommand::SaveSession).await,
        "save while stopping",
    );
    assert!(ok(writer.load_http_task(&key).await, "row at acknowledgement").is_none());
    drop(held);
    session.shutdown().await;
    ok(actor.await, "shutdown");
    drop(writer);
    ok(writer_join.await, "close");
}

#[tokio::test]
async fn pool_commands_late_metadata_upgrade_cannot_recreate_a_removed_task() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let (writer, writer_join) = ok(
        PersistWriter::spawn(dir.path().join("session.sqlite3")).await,
        "writer",
    );
    let (session, actor) = SessionActor::spawn_with_persist(
        SessionOptions {
            global: GlobalOptions {
                dir: dir.path().into(),
                enable_dht: false,
                enable_dht6: false,
                ..Default::default()
            },
        },
        Some(writer.clone()),
    );
    let uri = "magnet:?xt=urn:btih:0000000000000000000000000000000000000042";
    let gid = gid_of(
        &call(
            &session,
            SessionCommand::AddUri {
                uris: vec![uri.into()],
                options: BTreeMap::from([("motrix-await-selection".into(), "true".into())]),
                position: None,
            },
        )
        .await,
    );
    let mut held = ok(
        session.notices.reserve_many(EVENT_CHANNEL_CAPACITY).await,
        "hold upgrade",
    );
    ok(
        call(
            &session,
            SessionCommand::ForceRemove {
                gid: gid.to_string(),
            },
        )
        .await,
        "remove",
    );
    let bytes = build_v2_torrent(&vec![7; 128 * 1024], &dead_tracker());
    let meta = Arc::new(ok(crate::metainfo::Metainfo::parse(&bytes), "metainfo"));
    held.next()
        .unwrap_or_else(|| panic!("notice permit"))
        .send(TaskNotice::Ended {
            gid,
            outcome: TaskOutcome::Magnet(MagnetEnd::UpgradedPaused {
                chain: crate::magnet::MetadataChain {
                    metadata_gid: gid,
                    task_gid: gid,
                    metadata_uri: uri.into(),
                    paused: true,
                },
                meta,
                torrent: bytes,
            }),
        });
    drop(held);
    drop(ok(
        session.notices.reserve_many(EVENT_CHANNEL_CAPACITY).await,
        "upgrade dequeued",
    ));
    assert_eq!(tell_status_status(&session, gid).await, StatusKind::Removed);
    assert!(waiting_views(&session).await.is_empty());
    assert!(ok(writer.load_torrents_at_startup().await, "restart rows").is_empty());
    session.shutdown().await;
    ok(actor.await, "shutdown");
    drop(writer);
    ok(writer_join.await, "writer");
}

#[tokio::test]
async fn pool_commands_rejected_pause_does_not_change_a_seeds_pending_move() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let from = dir.path().join("from");
    let to = dir.path().join("to");
    ok(std::fs::create_dir(&from), "source");
    ok(std::fs::create_dir(&to), "destination");
    let (writer, writer_join) = ok(
        PersistWriter::spawn(dir.path().join("session.sqlite3")).await,
        "writer",
    );
    let (session, actor) =
        SessionActor::spawn_with_persist(SessionOptions::default(), Some(writer.clone()));
    let content = seed_content();
    let tracker = loopback_tracker(mini_seeder(content.clone()).await).await;
    let bytes = downloadable_v1_torrent(
        &content,
        &format!("http://{tracker}/announce"),
        "moving.bin",
    );
    let gid = gid_of(&call(&session, torrent_cmd(bytes, &from)).await);
    wait_until(async || global_stat(&session).await.num_seeding == 1).await;
    let held = ok(
        session.notices.reserve_many(EVENT_CHANNEL_CAPACITY).await,
        "hold teardown",
    );
    ok(
        call(
            &session,
            SessionCommand::MoveStorage {
                gid: gid.to_string(),
                dir: to.display().to_string(),
            },
        )
        .await,
        "move seed",
    );
    assert!(
        call(
            &session,
            SessionCommand::Pause {
                gid: gid.to_string()
            }
        )
        .await
        .is_err(),
        "already stopping for the move"
    );
    drop(held);
    wait_until(async || {
        to.join("moving.bin").is_file()
            && PersistedTaskConfig::from_json(&read_config_json(
                &dir.path().join("session.sqlite3"),
                &gid,
            ))
            .move_pending
            .is_none()
    })
    .await;
    // A session read follows the move commit and its admission pump.
    assert_eq!(tell_status_status(&session, gid).await, StatusKind::Seeding);
    session.shutdown().await;
    ok(actor.await, "shutdown");
    drop(writer);
    ok(writer_join.await, "writer");
}
