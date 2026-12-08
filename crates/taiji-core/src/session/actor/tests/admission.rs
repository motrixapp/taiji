#[tokio::test]
async fn media_admission_is_atomic_with_cookies_and_preserves_queue_order() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let db = dir.path().join("session.sqlite3");
    let (writer, join) = ok(PersistWriter::spawn(db.clone()).await, "writer");
    let options = SessionOptions {
        global: GlobalOptions {
            dir: dir.path().into(),
            max_concurrent_downloads: 0,
            ..Default::default()
        },
    };
    let (session, actor) = SessionActor::spawn_with_persist(options.clone(), Some(writer.clone()));
    let conn = ok(rusqlite::Connection::open(&db), "inspection");
    let gid = Gid::from_u64(73);
    let key = gid.to_string();
    let make_media = || SessionCommand::AddMedia {
        url: "http://127.0.0.1:1/entry".into(),
        options: BTreeMap::from([
            ("gid".into(), key.clone()),
            ("pause".into(), "true".into()),
            ("out".into(), "clip".into()),
        ]),
        cookies: vec![TaskCookieSpec {
            name: "test".into(),
            value: "v".into(),
            domain: "127.0.0.1".into(),
            path: "/".into(),
            host_only: true,
            secure: false,
            http_only: false,
            expires_utc: None,
        }],
        position: Some(0),
    };
    let http = gid_of(
        &call(
            &session,
            SessionCommand::AddUri {
                uris: vec!["http://127.0.0.1:1/file".into()],
                options: BTreeMap::new(),
                position: None,
            },
        )
        .await,
    );
    ok(conn.execute_batch("CREATE TRIGGER deny_cookie BEFORE INSERT ON task_cookie BEGIN SELECT RAISE(ABORT,'cookie rejected'); END;"),"fault");
    assert!(
        matches!(call(&session, make_media()).await,Err(SessionError::Failed{message}) if message.contains("cookie rejected"))
    );
    assert!(ok(writer.media_request_hash(&key).await, "hash").is_none());
    assert!(ok(writer.load_task_cookies(&key).await, "cookies").is_empty());
    assert_eq!(waiting_views(&session).await.len(), 1);
    ok(conn.execute_batch("DROP TRIGGER deny_cookie"), "retry");
    assert_eq!(gid_of(&call(&session, make_media()).await), gid);
    assert_eq!(gid_of(&call(&session, make_media()).await), gid);
    ok(conn.execute_batch("CREATE TRIGGER deny_reorder BEFORE UPDATE OF queue_pos ON http_task BEGIN SELECT RAISE(ABORT,'reorder rejected'); END;"), "fault");
    let move_http = SessionCommand::ChangePosition {
        gid: http.to_string(),
        pos: 0,
        how: OffsetMode::Set,
    };
    assert!(
        matches!(call(&session, move_http).await, Err(SessionError::Failed {message}) if message.contains("reorder rejected"))
    );
    assert_eq!(waiting_views(&session).await[0].gid, gid);
    ok(
        conn.execute_batch("DROP TRIGGER deny_reorder"),
        "clear fault",
    );
    ok(
        call(&session, SessionCommand::Unpause { gid: key.clone() }).await,
        "resume pending",
    );
    assert!(!ok(writer.load_pending_media().await, "pending")[0].paused);
    session.shutdown().await;
    ok(actor.await, "shutdown");
    let (session, actor) = SessionActor::spawn_with_persist(options, Some(writer.clone()));
    assert_eq!(
        waiting_views(&session)
            .await
            .iter()
            .map(|r| r.gid)
            .collect::<Vec<_>>(),
        [gid, http]
    );
    assert_eq!(
        ok(writer.load_task_cookies(&key).await, "recovered cookies").len(),
        1
    );
    ok(
        call(&session, SessionCommand::Pause { gid: key.clone() }).await,
        "pause pending",
    );
    assert!(ok(writer.load_pending_media().await, "pending")[0].paused);
    ok(
        call(&session, SessionCommand::Remove { gid: key.clone() }).await,
        "remove pending",
    );
    assert!(ok(writer.media_request_hash(&key).await, "receipt").is_none());
    session.shutdown().await;
    ok(actor.await, "shutdown");
    drop(writer);
    ok(join.await, "writer close");
}

#[tokio::test]
async fn startup_authorization_pages_and_validates_a_batch_before_releasing() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let (writer, join) = ok(
        PersistWriter::spawn(dir.path().join("session.db")).await,
        "writer",
    );
    let options = SessionOptions {
        global: GlobalOptions {
            max_concurrent_downloads: 0,
            motrix_startup_hold: true,
            dir: dir.path().into(),
            ..Default::default()
        },
    };
    let (session, actor) = SessionActor::spawn_with_persist(options.clone(), Some(writer.clone()));
    for n in 1..=257 {
        let key = Gid::from_u64(n).to_string();
        let request = SessionCommand::AddMedia {
            url: "https://example.invalid/clip".into(),
            options: BTreeMap::from([
                ("gid".into(), key),
                ("pause".into(), (n == 257).to_string()),
            ]),
            cookies: vec![],
            position: None,
        };
        assert_eq!(gid_of(&call(&session, request).await), Gid::from_u64(n));
    }
    session.shutdown().await;
    ok(actor.await, "close");
    let (session, actor) = SessionActor::spawn_with_persist(options, Some(writer.clone()));
    let list = |after| SessionCommand::ListStartupTasks { after };
    let CommandReply::StartupTasks {
        session_id,
        tasks,
        hold_enabled,
        next_after,
    } = ok(call(&session, list(None)).await, "first page")
    else {
        panic!("expected list")
    };
    assert!(hold_enabled);
    assert_eq!(tasks.len(), 256);
    assert_eq!(next_after, Some(Gid::from_u64(256)));
    let CommandReply::StartupTasks {
        tasks, next_after, ..
    } = ok(
        call(&session, list(next_after.map(|gid| gid.to_string()))).await,
        "second page",
    )
    else {
        panic!("expected list")
    };
    assert_eq!(tasks, [(Gid::from_u64(257), false)]);
    assert_eq!(next_after, None);
    let key = Gid::from_u64(1).to_string();
    let release = |gids| SessionCommand::ReleaseStartupTasks {
        session_id: session_id.clone(),
        gids,
    };
    assert!(
        call(&session, release(vec![key.clone(), "bad".into()]))
            .await
            .is_err()
    );
    let CommandReply::StartupTasks { tasks, .. } =
        ok(call(&session, list(None)).await, "rejected batch")
    else {
        panic!("expected list")
    };
    assert_eq!(tasks.first(), Some(&(Gid::from_u64(1), true)));
    ok(
        call(
            &session,
            release(vec![key.clone(), key, Gid::from_u64(257).to_string()]),
        )
        .await,
        "release runnable only",
    );
    let CommandReply::StartupTasks {
        tasks, next_after, ..
    } = ok(call(&session, list(None)).await, "remaining")
    else {
        panic!("expected list")
    };
    assert_eq!(tasks.len(), 256);
    assert_eq!(next_after, None);
    assert_eq!(tasks.first(), Some(&(Gid::from_u64(2), true)));
    assert_eq!(tasks.last(), Some(&(Gid::from_u64(257), false)));
    session.shutdown().await;
    ok(actor.await, "close");
    drop(writer);
    ok(join.await, "close writer");
}

#[tokio::test]
async fn partial_startup_recovers_siblings_and_refuses_host_reconciliation() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let db = dir.path().join("session.db");
    let (writer, writer_join) = ok(PersistWriter::spawn(db.clone()).await, "writer");
    let options = SessionOptions {
        global: GlobalOptions {
            dir: dir.path().into(),
            motrix_startup_hold: true,
            max_concurrent_downloads: 0,
            ..Default::default()
        },
    };
    let (session, actor) = SessionActor::spawn_with_persist(options.clone(), Some(writer.clone()));
    let mut gids = Vec::new();
    for uri in [
        "http://127.0.0.1:1/example",
        "magnet:?xt=urn:btih:1111111111111111111111111111111111111111",
        "magnet:?xt=urn:btih:2222222222222222222222222222222222222222",
    ] {
        gids.push(gid_of(
            &call(
                &session,
                SessionCommand::AddUri {
                    uris: vec![uri.into()],
                    options: BTreeMap::from([("pause".into(), "true".into())]),
                    position: None,
                },
            )
            .await,
        ));
    }
    session.shutdown().await;
    ok(actor.await, "first stop");
    let conn = ok(rusqlite::Connection::open(&db), "inspect");
    let damaged = gids[2].to_string();
    ok(
        conn.execute("UPDATE torrent SET name=x'ff' WHERE gid=?1", [&damaged]),
        "damage one row",
    );
    assert!(writer.load_torrents_at_startup().await.is_err());
    let (session, actor) = SessionActor::spawn_with_persist(options.clone(), Some(writer.clone()));
    let restored: Vec<_> = waiting_views(&session)
        .await
        .into_iter()
        .map(|t| t.gid)
        .collect();
    assert_eq!(restored, gids[..2]);
    let CommandReply::SessionInfo { session_id } =
        ok(call(&session, SessionCommand::GetSessionInfo).await, "info")
    else {
        panic!("session info")
    };
    for cmd in [
        SessionCommand::ListStartupTasks { after: None },
        SessionCommand::DiscardStartupTask {
            session_id: session_id.clone(),
            gid: gids[0].to_string(),
        },
        SessionCommand::ReleaseStartupTasks {
            session_id,
            gids: vec![gids[0].to_string()],
        },
    ] {
        assert!(
            matches!(call(&session,cmd).await, Err(SessionError::Failed{message}) if message.contains(&damaged))
        );
    }
    session.shutdown().await;
    ok(actor.await, "stop degraded");
    ok(
        conn.execute("UPDATE torrent SET name='repaired' WHERE gid=?1", [damaged]),
        "repair",
    );
    let (session, actor) = SessionActor::spawn_with_persist(options, Some(writer.clone()));
    let CommandReply::StartupTasks { tasks, .. } = ok(
        call(&session, SessionCommand::ListStartupTasks { after: None }).await,
        "restored",
    ) else {
        panic!("inventory")
    };
    assert_eq!(tasks.len(), 3);
    session.shutdown().await;
    ok(actor.await, "shutdown");
    drop(writer);
    ok(writer_join.await, "writer shutdown");
}
