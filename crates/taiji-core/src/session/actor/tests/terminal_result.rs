#[tokio::test]
async fn bt_terminal_result_commits_before_notice_and_retries_once() {
    let dir = ok(tempfile::tempdir(), "tempdir");
    let db = dir.path().join("session.db");
    let (writer, join) = ok(PersistWriter::spawn(db.clone()).await, "writer");
    let conn = ok(rusqlite::Connection::open(&db), "inspect");
    let reject_terminal = || {
        ok(
            conn.execute_batch(
                "CREATE TRIGGER block_terminal BEFORE UPDATE OF state ON torrent
         WHEN NEW.state='error' BEGIN SELECT RAISE(ABORT,'storage unavailable'); END;",
            ),
            "deny terminal",
        )
    };
    reject_terminal();
    let (session, actor) = SessionActor::spawn_with_persist(
        SessionOptions {
            global: GlobalOptions {
                dir: dir.path().into(),
                enable_dht: false,
                enable_dht6: false,
                bt_lsd: false,
                ..Default::default()
            },
        },
        Some(writer.clone()),
    );
    let mut events = session.subscribe_events();
    let add = |hash: &str| SessionCommand::AddUri {
        uris: vec![format!("magnet:?xt=urn:btih:{hash}")],
        options: BTreeMap::new(),
        position: None,
    };
    let pending = async |gid: Gid| {
        wait_until(async || {
            let reply = call(&session, SessionCommand::TellStatus {gid:gid.to_string(), keys:vec![]}).await;
            matches!(reply, Err(SessionError::Failed {message}) if message.contains("awaiting storage"))
        }).await;
    };
    let gid = gid_of(&call(&session, add(&"1".repeat(40))).await);
    pending(gid).await;
    assert!(
        ok(
            writer.load_download_result(&gid.to_string()).await,
            "result"
        )
        .is_none()
    );
    assert!(call(&session, SessionCommand::SaveSession).await.is_err());
    while let Ok(event) = events.try_recv() {
        assert_ne!(event.kind, EventKind::Error);
    }
    ok(
        conn.execute_batch("DROP TRIGGER block_terminal"),
        "enable writes",
    );
    let event = ok(
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let ev = ok(events.recv().await, "notice");
                if ev.gid == gid && ev.kind == EventKind::Error {
                    break ev;
                }
            }
        })
        .await,
        "retry",
    );
    assert!(
        ok(
            writer.load_download_result(&event.gid.to_string()).await,
            "committed result"
        )
        .is_some()
    );
    ok(
        call(&session, SessionCommand::SaveSession).await,
        "save committed",
    );
    assert!(events.try_recv().is_err());
    // A removal can win during the retry window without resurrecting the row.
    reject_terminal();
    let removed = gid_of(&call(&session, add(&"2".repeat(40))).await);
    pending(removed).await;
    assert_eq!(
        gid_of(
            &call(
                &session,
                SessionCommand::Remove {
                    gid: removed.to_string()
                }
            )
            .await
        ),
        removed
    );
    ok(
        conn.execute_batch("DROP TRIGGER block_terminal"),
        "clear fault",
    );
    ok(call(&session, SessionCommand::SaveSession).await, "flush");
    assert!(
        ok(
            writer.load_torrent_outcome(&removed.to_string()).await,
            "removed receipt"
        )
        .is_none()
    );
    while let Ok(event) = events.try_recv() {
        assert!(!(event.gid == removed && event.kind == EventKind::Error));
    }
    session.shutdown().await;
    ok(actor.await, "shutdown");
    drop(writer);
    ok(join.await, "writer shutdown");
}
