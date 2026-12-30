use super::*;
use crate::cluster::membership::{MemberState, MemberView, STORE};
use crate::config::schema::ClusterConfig;
use crate::config::write_lock::acquire_for_migration;

const POLL: Option<Duration> = Some(Duration::from_secs(15));

struct Fixture {
    _dir: tempfile::TempDir,
    master: PathBuf,
    credential: SecondaryCredential,
    cache: RosterCache,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let master = dir.path().join("config.toml");
        let fixture = Self {
            _dir: dir,
            master,
            credential: SecondaryCredential {
                cluster_id: "cluster".into(),
                node_id: "secondary".into(),
                primary_node_id: "primary".into(),
                primary: "https://127.0.0.1:8053".into(),
                fingerprint: "a".repeat(64),
                credential: SecretString("test".into()),
            },
            cache: RosterCache::default(),
        };
        fixture.write_credential();
        fixture
    }

    fn write_credential(&self) {
        let guard = acquire_for_migration(&self.master).unwrap();
        PrivateStore::open(&guard, STORE)
            .unwrap()
            .write(
                "secondary.json",
                &serde_json::to_vec(&self.credential).unwrap(),
            )
            .unwrap();
    }

    fn stamp(&self) -> FileStamp {
        let guard = acquire_for_migration(&self.master).unwrap();
        let files = PrivateStore::open(&guard, STORE).unwrap();
        files.stamp(ROSTER).unwrap()
    }

    fn read(&self, cache: &RosterCache) -> CachedRoster {
        let guard = acquire_for_migration(&self.master).unwrap();
        cache.read(&guard).unwrap().unwrap()
    }

    fn poll(&self, roster: CachedRoster) {
        self.cache
            .record(&self.master, &self.credential, roster, POLL)
            .unwrap();
    }
}

fn roster(observed_at: u64) -> CachedRoster {
    CachedRoster {
        cluster_id: "cluster".into(),
        primary_node_id: "primary".into(),
        primary_name: "Primary".into(),
        observed_at,
        live: false,
        peers: vec![MemberView {
            node_id: "secondary".into(),
            name: "Secondary".into(),
            state: MemberState::Active,
            admitted_at: 1,
            expires_at: None,
            endpoint: None,
            sync: Some("current".into()),
            last_confirmation_secs: Some(15),
            fingerprint: None,
        }],
    }
}

#[test]
fn roster_and_saved_confirmations_expire_after_three_local_poll_intervals() {
    for (interval, age, expected) in [
        (15, 45, "current"),
        (15, 46, "stale"),
        (60, 46, "current"),
        (60, 180, "current"),
        (60, 181, "stale"),
        (5, 15, "current"),
        (5, 16, "stale"),
        (u64::MAX / 3 + 1, 46, "current"),
    ] {
        let config = ClusterConfig {
            poll_interval_secs: interval,
            ..Default::default()
        };
        let confirmed = std::time::Instant::now();
        let observer = crate::cluster::ClusterObserve::new_secondary(
            None,
            "https://192.0.2.10:8080".into(),
            config.stale_after_secs(),
        );
        observer.store_sync(crate::cluster::SyncStatus {
            last_config_hash: Some("a".repeat(64)),
            last_sync: Some(confirmed),
            last_poll_ok: true,
            synced_at_least_once: true,
            last_error: None,
        });
        let view = observer
            .sync_view(confirmed + Duration::from_secs(age))
            .unwrap();
        assert_eq!(view.last_poll_ok, expected == "current");

        let mut saved = roster(100);
        saved.peers[0].last_confirmation_secs = Some(0);
        let rows = saved.clone().views(&config, 100 + age);
        for row in rows {
            assert_eq!(
                row.sync.as_deref(),
                Some(expected),
                "poll {interval}, age {age}"
            );
            assert_eq!(row.last_confirmation_secs, Some(age));
        }

        saved.peers[0].last_confirmation_secs = Some(age);
        let rows = saved.views(&config, 100);
        assert_eq!(rows[0].sync.as_deref(), Some(expected));
        assert_eq!(rows[1].sync.as_deref(), Some("current"));
    }
}

#[test]
fn live_roster_respects_primary_verdicts_until_contact_expires() {
    let config = ClusterConfig {
        poll_interval_secs: 60,
        ..Default::default()
    };
    let mut live = roster(100);
    live.live = true;
    live.peers[0].last_confirmation_secs = Some(181);
    let mut quiet = live.peers[0].clone();
    quiet.node_id = "quiet".into();
    quiet.sync = Some("stale".into());
    quiet.last_confirmation_secs = Some(1);
    live.peers.push(quiet);

    let rows = live.clone().views(&config, 280);
    assert_eq!(rows[0].sync.as_deref(), Some("current"));
    assert_eq!(rows[0].last_confirmation_secs, Some(361));
    assert_eq!(rows[1].sync.as_deref(), Some("stale"));
    assert_eq!(rows[2].sync.as_deref(), Some("current"));
    assert!(live
        .views(&config, 281)
        .iter()
        .all(|row| row.sync.as_deref() == Some("stale")));
}

#[test]
fn idle_polls_refresh_live_ages_and_checkpoint_from_the_last_write() {
    let f = Fixture::new();
    f.poll(roster(100));
    let stamp = f.stamp();
    let mut latest = roster(116);
    latest.peers[0].last_confirmation_secs = Some(16);
    f.poll(latest);
    assert!(stamp.is_current());
    let live = f.read(&f.cache);
    assert_eq!(live.observed_at, 116);
    let cold = RosterCache::default();
    assert_eq!(f.read(&cold).observed_at, 100);

    let config = Default::default();
    let offline = f.read(&cold).views(&config, 146);
    let online = live.clone().views(&config, 146);
    assert_eq!(offline[1].sync.as_deref(), Some("stale"));
    assert_eq!(online[1].sync.as_deref(), Some("current"));
    assert_eq!(offline[1].last_confirmation_secs, Some(46));
    assert_eq!(online[1].last_confirmation_secs, Some(30));

    let rows = live.clone().views(&config, 161);
    assert_eq!(rows[0].last_confirmation_secs, Some(61));
    assert_eq!(rows[1].last_confirmation_secs, Some(45));
    assert!(rows
        .iter()
        .all(|row| row.sync.as_deref() == Some("current")));
    assert!(live
        .views(&config, 162)
        .iter()
        .all(|row| row.sync.as_deref() == Some("stale")));

    f.poll(roster(130));
    assert!(stamp.is_current());
    assert_eq!(f.read(&cold).observed_at, 100);
}

#[test]
fn sixty_idle_polls_write_three_checkpoints_and_keep_live_status_fresh() {
    let f = Fixture::new();
    let cold = RosterCache::default();
    let mut writes = Vec::new();
    for tick in 0..60 {
        let now = 100 + tick * 15;
        let before = f.stamp();
        let mut next = roster(now);
        let mut quiet = next.peers[0].clone();
        quiet.node_id = "quiet".into();
        quiet.sync = Some("stale".into());
        quiet.last_confirmation_secs = Some(now);
        next.peers.push(quiet);
        f.poll(next);
        if !before.is_current() {
            writes.push(now);
        }
        let live = f.read(&f.cache);
        assert_eq!(live.observed_at, now);
        let rows = live.views(&Default::default(), now);
        assert_eq!(rows[0].sync.as_deref(), Some("current"));
        assert_eq!(rows[1].sync.as_deref(), Some("stale"));
        assert_eq!(rows[1].last_confirmation_secs, Some(now));
        assert_eq!(rows[2].sync.as_deref(), Some("current"));
    }
    assert_eq!(writes, [100, 400, 700]);
    let saved = f.read(&cold);
    assert_eq!(saved.observed_at, 700);
    assert!(saved
        .views(&Default::default(), 985)
        .iter()
        .all(|peer| peer.sync.as_deref() == Some("stale")));

    let mut restarted = f.read(&cold);
    restarted.observed_at = 990;
    restarted.peers[1].last_confirmation_secs = Some(990);
    let stamp = f.stamp();
    cold.record(&f.master, &f.credential, restarted, POLL)
        .unwrap();
    assert!(!stamp.is_current());
    assert_eq!(f.read(&f.cache).observed_at, 990);
}

#[test]
fn offline_confirmation_expires_independently_and_future_observations_are_stale() {
    let f = Fixture::new();
    f.poll(roster(100));
    let cold = f.read(&RosterCache::default());
    let config = Default::default();
    let boundary = cold.clone().views(&config, 130);
    assert_eq!(boundary[0].sync.as_deref(), Some("current"));
    let expired = cold.clone().views(&config, 131);
    assert_eq!(expired[0].last_confirmation_secs, Some(46));
    assert_eq!(expired[0].sync.as_deref(), Some("stale"));
    assert_eq!(expired[1].sync.as_deref(), Some("current"));
    assert!(cold
        .views(&config, 99)
        .iter()
        .all(|row| row.sync.as_deref() == Some("stale")));
}

#[test]
fn confirmation_drift_is_bounded_even_within_the_checkpoint_period() {
    let f = Fixture::new();
    f.poll(roster(100));
    let cold = RosterCache::default();
    let mut next = roster(115);
    next.peers[0].last_confirmation_secs = Some(31);
    f.poll(next.clone());
    assert_eq!(f.read(&cold).observed_at, 115);

    next.observed_at = 130;
    next.peers[0].last_confirmation_secs = Some(16);
    f.poll(next.clone());
    assert_eq!(f.read(&cold).observed_at, 115);
    next.observed_at = 145;
    next.peers[0].last_confirmation_secs = Some(12);
    f.poll(next);
    assert_eq!(f.read(&cold).observed_at, 145);
}

#[test]
fn confirmation_loss_and_roster_changes_are_immediately_durable() {
    let f = Fixture::new();
    f.poll(roster(100));
    let cold = RosterCache::default();
    let mut next = roster(101);
    next.peers[0].last_confirmation_secs = None;
    f.poll(next.clone());
    assert_eq!(f.read(&cold).observed_at, 101);
    next.observed_at = 102;
    next.peers[0].sync = Some("pending".into());
    f.poll(next.clone());
    assert_eq!(f.read(&cold).observed_at, 102);
    next.observed_at = 103;
    next.peers[0].state = MemberState::Revoked;
    next.peers[0].sync = Some("revoked".into());
    f.poll(next);
    let rows = f.read(&cold).views(&Default::default(), 200);
    assert_eq!(rows[0].sync.as_deref(), Some("revoked"));
    assert_eq!(rows[1].sync.as_deref(), Some("stale"));
}

#[test]
fn replacing_either_private_file_invalidates_the_live_observation() {
    let mut f = Fixture::new();
    f.poll(roster(100));
    f.poll(roster(105));
    assert_eq!(f.read(&f.cache).observed_at, 105);
    {
        let guard = acquire_for_migration(&f.master).unwrap();
        PrivateStore::open(&guard, STORE)
            .unwrap()
            .write(ROSTER, &serde_json::to_vec(&roster(101)).unwrap())
            .unwrap();
    }
    assert_eq!(f.read(&f.cache).observed_at, 101);
    f.poll(roster(106));
    f.poll(roster(107));
    let old = f.credential.clone();
    f.credential.credential = SecretString("rotated".into());
    f.write_credential();
    assert_eq!(f.read(&f.cache).observed_at, 106);
    let stamp = f.stamp();
    assert!(f.cache.record(&f.master, &old, roster(108), POLL).is_err());
    let mut wrong = roster(109);
    wrong.cluster_id = "other".into();
    assert!(f
        .cache
        .record(&f.master, &f.credential, wrong, POLL)
        .is_err());
    assert!(stamp.is_current());
    f.poll(roster(110));
    assert!(!stamp.is_current());
}

#[test]
fn bootstrap_clock_regression_and_long_intervals_force_checkpoints() {
    let f = Fixture::new();
    f.poll(roster(100));
    f.poll(roster(115));
    for (now, interval) in [
        (114, POLL),
        (115, None),
        (116, Some(Duration::from_secs(60))),
    ] {
        let stamp = f.stamp();
        f.cache
            .record(&f.master, &f.credential, roster(now), interval)
            .unwrap();
        assert!(!stamp.is_current());
    }
}
