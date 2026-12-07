// Run with cargo test -p taiji-core --lib bench_global_stat_and_pause -- --ignored --nocapture.
// Queue a real pause behind each stat query. The extra waiting task can be
// paused and resumed without replacing an engine or changing the active count.
#[tokio::test]
#[ignore = "manual session control latency benchmark"]
async fn bench_global_stat_and_pause() {
    for active in [1, 16, 64] {
        let dir = ok(tempfile::tempdir(), "tempdir");
        let (session, actor) = SessionActor::spawn_with(SessionOptions {
            global: GlobalOptions {
                dir: dir.path().to_owned(),
                max_concurrent_downloads: active,
                enable_dht: false,
                enable_dht6: false,
                ..Default::default()
            },
        });
        let content = vec![27; 128 * 1024];
        let add = |index| {
            torrent_cmd(
                build_v2_torrent_named(&content, &dead_tracker(), &format!("task-{index}")),
                dir.path(),
            )
        };
        for index in 0..active {
            gid_of(&call(&session, add(index)).await);
        }
        let gid = gid_of(&call(&session, add(active)).await).to_string();
        let mut stats = Vec::new();
        let mut pauses = Vec::new();
        let mut interval = tokio::time::interval(Duration::from_millis(80));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        for _ in 0..128 {
            interval.tick().await;
            let start = Instant::now();
            let read = async {
                assert_eq!(num_active(&session).await, active as u64);
                start.elapsed()
            };
            let pause = async {
                ok(
                    call(&session, SessionCommand::Pause { gid: gid.clone() }).await,
                    "pause",
                );
                start.elapsed()
            };
            let (stat_latency, pause_latency) = tokio::join!(biased; read, pause);
            stats.push(stat_latency.as_micros());
            pauses.push(pause_latency.as_micros());
            ok(
                call(&session, SessionCommand::Unpause { gid: gid.clone() }).await,
                "unpause",
            );
        }
        stats.sort_unstable();
        pauses.sort_unstable();
        // Nearest ranks for 128 observations: 122nd (p95), 127th (p99).
        println!(
            "active={active} us: stat p95={} p99={}  pause p95={} p99={}",
            stats[121], stats[126], pauses[121], pauses[126]
        );
        session.shutdown().await;
        ok(actor.await, "shutdown");
    }
}
