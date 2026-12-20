//! Photo storage and API over real mTLS connections, with two users that each have a
//! real share folder. Every photo is synthetic bytes made by the test.

mod common;

use std::{
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    time::Duration,
};

use aws_lc_rs::digest;
use burrow_server::config::Limits;
use common::{Client, Fixture, FixtureOptions, Identity, Response, RunningServer, blocking};

struct Photo {
    bytes: Vec<u8>,
    hash: String,
}

fn photo(seed: &str) -> Photo {
    photo_of(format!("synthetic photo bytes for {seed}").into_bytes())
}

fn photo_of(bytes: Vec<u8>) -> Photo {
    let hash = digest::digest(&digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Photo { bytes, hash }
}

/// Handshakes never wait for a registry slot, so a device opening eight connections at once
/// needs a per-device lookup cap of eight. Uploads never wait for a write slot either (a busy
/// server refuses them at once), so eight uploads at once need room for eight writers, and
/// for the share operation of each one's existence check on top.
fn eight_concurrent_uploads(limits: &mut Limits) {
    limits.max_registry_lookups_per_device = 8;
    limits.max_writes_per_user = 8;
    limits.max_share_ops_per_user = 16;
}

const TAKEN: &str = "2024-05-17T10:00:00+02:00";

struct Env {
    fx: Fixture,
    server: RunningServer,
}

impl Env {
    async fn new() -> Self {
        Self::with_limits(|_| {}).await
    }

    async fn with_limits(adjust: impl FnOnce(&mut Limits)) -> Self {
        let mut limits = Limits::default();
        adjust(&mut limits);
        let fx = Fixture::new(FixtureOptions {
            limits,
            ..FixtureOptions::default()
        });
        let server = fx.start().await;
        Self { fx, server }
    }

    async fn request(
        &self,
        who: &Identity,
        method: &'static str,
        path: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Response {
        let config = self.fx.client_config(Some(who));
        let addr = self.server.addr;
        blocking(move || {
            let headers: Vec<(&str, &str)> = headers
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect();
            Client::open(addr, config)
                .send(method, &path, &headers, &body)
                .expect("the server answers")
        })
        .await
    }

    async fn put_with(
        &self,
        who: &Identity,
        photo: &Photo,
        name: &str,
        taken: Option<&str>,
    ) -> u16 {
        let mut headers = vec![("X-Burrow-Filename".to_owned(), name.to_owned())];
        if let Some(taken) = taken {
            headers.push(("X-Burrow-Taken-At".to_owned(), taken.to_owned()));
        }
        self.request(
            who,
            "PUT",
            format!("/v1/photos/{}", photo.hash),
            headers,
            photo.bytes.clone(),
        )
        .await
        .status
    }

    /// Upload with a plain ASCII name (needs no escaping) and the standard date.
    async fn put(&self, who: &Identity, photo: &Photo, name: &str) -> u16 {
        self.put_with(who, photo, name, Some(TAKEN)).await
    }

    /// Start an upload on its own thread, so several can be in flight at once.
    fn put_task(&self, who: &Identity, photo: &Photo, name: &str) -> tokio::task::JoinHandle<u16> {
        let config = self.fx.client_config(Some(who));
        let addr = self.server.addr;
        let path = format!("/v1/photos/{}", photo.hash);
        let (bytes, name) = (photo.bytes.clone(), name.to_owned());
        tokio::task::spawn_blocking(move || {
            let headers = [
                ("X-Burrow-Filename", name.as_str()),
                ("X-Burrow-Taken-At", TAKEN),
            ];
            Client::open(addr, config)
                .send("PUT", &path, &headers, &bytes)
                .expect("the server answers")
                .status
        })
    }

    async fn head(&self, who: &Identity, hash: &str) -> u16 {
        self.request(who, "HEAD", format!("/v1/photos/{hash}"), vec![], vec![])
            .await
            .status
    }

    async fn have(&self, who: &Identity, hashes: &[&str]) -> Response {
        let body = serde_json::to_vec(hashes).unwrap();
        self.request(
            who,
            "POST",
            "/v1/photos/have".into(),
            vec![("Content-Type".into(), "application/json".into())],
            body,
        )
        .await
    }

    async fn missing(&self, who: &Identity, hashes: &[&str]) -> Vec<String> {
        let response = self.have(who, hashes).await;
        assert_eq!(response.status, 200, "{response:?}");
        serde_json::from_str(&response.body).unwrap()
    }

    fn alice_share(&self) -> PathBuf {
        self.fx.share("alice")
    }

    fn rows(&self) -> usize {
        let conn = rusqlite::Connection::open(&self.fx.config.database).unwrap();
        conn.query_row("SELECT count(*) FROM photos", [], |r| r.get::<_, i64>(0))
            .unwrap()
            .try_into()
            .unwrap()
    }
}

/// Every file and link below `root` (the marker excluded), as sorted relative paths.
fn tree(root: &Path) -> Vec<String> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                walk(&entry.path(), root, out);
            } else {
                out.push(
                    entry
                        .path()
                        .strip_prefix(root)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                );
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.retain(|p| p != ".burrow-share");
    out.sort();
    out
}

/// Every entry below `root` including folders, so a stray folder is noticed too.
fn entries(root: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    out.sort();
    out
}

async fn join_all(tasks: Vec<tokio::task::JoinHandle<u16>>) -> Vec<u16> {
    let mut out = Vec::new();
    for task in tasks {
        out.push(task.await.unwrap());
    }
    out
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

#[tokio::test]
async fn a_photo_is_created_then_reported_present_even_under_another_name() {
    let env = Env::new().await;
    let p = photo("one");
    assert_eq!(env.put(&env.fx.alice, &p, "IMG_0001.jpg").await, 201);
    assert_eq!(env.put(&env.fx.alice, &p, "IMG_0001.jpg").await, 200);
    assert_eq!(env.put(&env.fx.alice, &p, "renamed.jpg").await, 200);
    assert_eq!(tree(&env.alice_share()), ["2024/05/IMG_0001.jpg"]);
    assert_eq!(
        std::fs::read(env.alice_share().join("2024/05/IMG_0001.jpg")).unwrap(),
        p.bytes
    );
    assert_eq!(env.head(&env.fx.alice, &p.hash).await, 200);
    assert_eq!(env.head(&env.fx.alice, &photo("other").hash).await, 404);
    assert_eq!(env.rows(), 1);
}

#[tokio::test]
async fn the_name_is_kept_exactly_as_sent() {
    let env = Env::new().await;
    // Percent-encoded UTF-8 on the wire; the file carries the decoded name, byte for byte.
    let cases = [
        (
            "%C3%A9t%C3%A9%202024%20%28final%29.JPG",
            "été 2024 (final).JPG",
        ),
        ("%E6%97%A5%E6%9C%AC%E8%AA%9E.heic", "日本語.heic"),
        ("100%25.jpg", "100%.jpg"),
        ("UPPER.JPG", "UPPER.JPG"),
        ("no-extension", "no-extension"),
    ];
    for (i, (encoded, decoded)) in cases.iter().enumerate() {
        let p = photo(&format!("name {i}"));
        assert_eq!(env.put(&env.fx.alice, &p, encoded).await, 201, "{encoded}");
        assert_eq!(
            std::fs::read(env.alice_share().join("2024/05").join(decoded)).unwrap(),
            p.bytes
        );
    }
}

#[tokio::test]
async fn photos_without_a_date_go_to_unknown_date_and_dates_use_the_clients_calendar() {
    let env = Env::new().await;
    assert_eq!(
        env.put_with(&env.fx.alice, &photo("a"), "a.jpg", None)
            .await,
        201
    );
    assert_eq!(
        env.put_with(
            &env.fx.alice,
            &photo("b"),
            "b.jpg",
            Some("2023-12-31T23:30:00-05:00")
        )
        .await,
        201
    );
    assert_eq!(
        env.put_with(
            &env.fx.alice,
            &photo("c"),
            "c.jpg",
            Some("2024-01-01T00:00:00Z")
        )
        .await,
        201
    );
    assert_eq!(
        tree(&env.alice_share()),
        ["2023/12/b.jpg", "2024/01/c.jpg", "unknown-date/a.jpg"]
    );
}

#[tokio::test]
async fn unsafe_names_are_refused_with_400_and_nothing_is_written() {
    let env = Env::new().await;
    let long = "a".repeat(241);
    let mut unsafe_names: Vec<String> = [
        "..",
        ".",
        "a%2Fb",
        "%2E%2E%2Fescape.jpg",
        "a%5Cb",
        "a%00b",
        "a%0Ab",
        "a%09b",
        "a%1Fb",
        "a%7Fb",
        "a%C2%85b",
        ".hidden",
        ".burrow-tmp",
        ".burrow-share",
        "trailing.",
        "trailing%20",
        "a%3Ab",
        "a%2Ab",
        "a%3Fb",
        "a%22b",
        "a%3Cb",
        "a%3Eb",
        "a%7Cb",
        "CON",
        "con.jpg",
        "PRN",
        "AUX.txt",
        "NUL",
        "COM1",
        "lpt9.png",
        "a%FFb",
        "%C3%28",
        "bad%zzescape",
        "trailing%",
        "",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    unsafe_names.push(long);
    let p = photo("never stored");
    for name in &unsafe_names {
        assert_eq!(env.put(&env.fx.alice, &p, name).await, 400, "{name:?}");
    }
    // No header at all, and a repeated header.
    let path = format!("/v1/photos/{}", p.hash);
    let missing = env
        .request(&env.fx.alice, "PUT", path.clone(), vec![], p.bytes.clone())
        .await;
    assert_eq!(missing.status, 400);
    let twice = env
        .request(
            &env.fx.alice,
            "PUT",
            path,
            vec![
                ("X-Burrow-Filename".into(), "a.jpg".into()),
                ("X-Burrow-Filename".into(), "b.jpg".into()),
            ],
            p.bytes.clone(),
        )
        .await;
    assert_eq!(twice.status, 400);
    // Not even the temporary folder was created.
    assert_eq!(entries(&env.alice_share()), [".burrow-share"]);
    assert_eq!(env.rows(), 0);
}

#[tokio::test]
async fn a_name_at_the_length_limit_is_accepted() {
    let env = Env::new().await;
    let name = format!("{}.jpg", "a".repeat(236));
    assert_eq!(env.put(&env.fx.alice, &photo("long"), &name).await, 201);
    assert_eq!(tree(&env.alice_share()), [format!("2024/05/{name}")]);
}

#[tokio::test]
async fn bad_dates_and_bad_hash_segments_are_refused_with_400_and_nothing_is_written() {
    let env = Env::new().await;
    let p = photo("dates");
    for date in [
        "",
        "yesterday",
        "2024-05-17",
        "2024-05-17 10:00:00",
        "2024-13-01T00:00:00Z",
        "2024-05-17T10:00:00",
    ] {
        assert_eq!(
            env.put_with(&env.fx.alice, &p, "a.jpg", Some(date)).await,
            400,
            "{date:?}"
        );
    }
    let headers = vec![("X-Burrow-Filename".to_owned(), "a.jpg".to_owned())];
    for segment in [
        "..",
        "abc",
        "A".repeat(64).as_str(),
        &"g".repeat(64),
        &"a".repeat(63),
        &"a".repeat(65),
        "%2e%2e",
        "..%2F..%2Fbob",
        &format!("{}%2Fx", "a".repeat(60)),
    ] {
        let path = format!("/v1/photos/{segment}");
        let put = env
            .request(
                &env.fx.alice,
                "PUT",
                path.clone(),
                headers.clone(),
                p.bytes.clone(),
            )
            .await;
        assert_eq!(put.status, 400, "PUT {segment}");
        let head = env
            .request(&env.fx.alice, "HEAD", path, vec![], vec![])
            .await;
        assert_eq!(head.status, 400, "HEAD {segment}");
    }
    assert_eq!(entries(&env.alice_share()), [".burrow-share"]);
}

#[tokio::test]
async fn a_different_photo_with_the_same_name_gets_a_numbered_suffix() {
    let env = Env::new().await;
    for (seed, name) in [
        ("a", "same.jpg"),
        ("b", "same.jpg"),
        ("c", "same.jpg"),
        ("d", "plain"),
        ("e", "plain"),
    ] {
        assert_eq!(env.put(&env.fx.alice, &photo(seed), name).await, 201);
    }
    assert_eq!(
        tree(&env.alice_share()),
        [
            "2024/05/plain",
            "2024/05/plain (2)",
            "2024/05/same (2).jpg",
            "2024/05/same (3).jpg",
            "2024/05/same.jpg"
        ]
    );
    // The first photo kept the plain name.
    assert_eq!(
        std::fs::read(env.alice_share().join("2024/05/same.jpg")).unwrap(),
        photo("a").bytes
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn different_photos_with_one_name_uploaded_concurrently_all_survive() {
    let env = Env::with_limits(eight_concurrent_uploads).await;
    let photos: Vec<Photo> = (0..8).map(|i| photo(&format!("race {i}"))).collect();
    let tasks: Vec<_> = photos
        .iter()
        .map(|p| env.put_task(&env.fx.alice, p, "same.jpg"))
        .collect();
    let statuses = join_all(tasks).await;
    assert_eq!(statuses, vec![201; 8]);
    assert_eq!(tree(&env.alice_share()).len(), 8);
    let mut stored: Vec<Vec<u8>> = tree(&env.alice_share())
        .iter()
        .map(|p| std::fs::read(env.alice_share().join(p)).unwrap())
        .collect();
    stored.sort();
    let mut sent: Vec<Vec<u8>> = photos.iter().map(|p| p.bytes.clone()).collect();
    sent.sort();
    assert_eq!(stored, sent);
    assert_eq!(env.rows(), 8);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_photo_uploaded_concurrently_leaves_one_file_and_one_row() {
    let env = Env::with_limits(eight_concurrent_uploads).await;
    let p = photo("twins");
    let tasks: Vec<_> = (0..8)
        .map(|i| env.put_task(&env.fx.alice, &p, &format!("twin-{i}.jpg")))
        .collect();
    let statuses = join_all(tasks).await;
    assert_eq!(
        statuses.iter().filter(|s| **s == 201).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        statuses.iter().filter(|s| **s == 200).count(),
        7,
        "{statuses:?}"
    );
    assert_eq!(
        tree(&env.alice_share()).len(),
        1,
        "{:?}",
        tree(&env.alice_share())
    );
    assert_eq!(env.rows(), 1);
    assert_eq!(env.head(&env.fx.alice, &p.hash).await, 200);
}

#[tokio::test]
async fn a_photo_deleted_by_hand_is_reported_missing_and_can_be_uploaded_again() {
    let env = Env::new().await;
    let (kept, lost) = (photo("kept"), photo("lost"));
    env.put(&env.fx.alice, &kept, "kept.jpg").await;
    env.put(&env.fx.alice, &lost, "lost.jpg").await;
    std::fs::remove_file(env.alice_share().join("2024/05/lost.jpg")).unwrap();
    assert_eq!(env.head(&env.fx.alice, &kept.hash).await, 200);
    assert_eq!(env.head(&env.fx.alice, &lost.hash).await, 404);
    assert_eq!(env.rows(), 1, "the stale row is dropped");
    assert_eq!(env.put(&env.fx.alice, &lost, "lost.jpg").await, 201);
    // `have` sees it too.
    std::fs::remove_file(env.alice_share().join("2024/05/lost.jpg")).unwrap();
    assert_eq!(
        env.missing(&env.fx.alice, &[&kept.hash, &lost.hash]).await,
        vec![lost.hash.clone()]
    );
    // A photo replaced by a folder or a link is not a photo either.
    std::fs::remove_file(env.alice_share().join("2024/05/kept.jpg")).unwrap();
    symlink("/etc/hostname", env.alice_share().join("2024/05/kept.jpg")).unwrap();
    assert_eq!(env.head(&env.fx.alice, &kept.hash).await, 404);
}

#[tokio::test]
async fn no_symlink_is_followed_inside_a_share() {
    for link_at in ["2024", "2024/05", ".burrow-tmp"] {
        let env = Env::new().await;
        let outside = tempfile::tempdir().unwrap();
        let link = env.alice_share().join(link_at);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(outside.path(), &link).unwrap();
        assert_eq!(
            env.put(&env.fx.alice, &photo("x"), "x.jpg").await,
            503,
            "{link_at}"
        );
        assert!(
            std::fs::read_dir(outside.path()).unwrap().next().is_none(),
            "{link_at}: wrote through the link"
        );
        assert_eq!(env.rows(), 0);
        // Another user keeps working.
        assert_eq!(env.put(&env.fx.bob, &photo("x"), "x.jpg").await, 201);
    }
}

#[tokio::test]
async fn a_link_with_the_photos_name_is_left_alone() {
    let env = Env::new().await;
    let outside = tempfile::tempdir().unwrap();
    let victim = outside.path().join("victim.jpg");
    std::fs::write(&victim, b"precious").unwrap();
    std::fs::create_dir_all(env.alice_share().join("2024/05")).unwrap();
    symlink(&victim, env.alice_share().join("2024/05/x.jpg")).unwrap();
    assert_eq!(env.put(&env.fx.alice, &photo("x"), "x.jpg").await, 201);
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
    assert_eq!(
        std::fs::read(env.alice_share().join("2024/05/x (2).jpg")).unwrap(),
        photo("x").bytes
    );
}

#[tokio::test]
async fn a_missing_wrong_or_absent_share_marker_gives_503_and_writes_nothing() {
    for case in ["missing", "wrong", "unmounted"] {
        let env = Env::new().await;
        let share = env.alice_share();
        match case {
            "missing" => std::fs::remove_file(share.join(".burrow-share")).unwrap(),
            "wrong" => {
                std::fs::write(share.join(".burrow-share"), env.fx.bob_id.to_string()).unwrap()
            }
            _ => std::fs::remove_dir_all(&share).unwrap(),
        }
        let p = photo("x");
        assert_eq!(env.put(&env.fx.alice, &p, "x.jpg").await, 503, "{case}");
        assert_eq!(env.head(&env.fx.alice, &p.hash).await, 503, "{case}");
        assert_eq!(
            env.have(&env.fx.alice, &[&p.hash]).await.status,
            503,
            "{case}"
        );
        match case {
            "unmounted" => assert!(
                !share.exists(),
                "the missing mount point must not be created"
            ),
            "missing" => assert!(entries(&share).is_empty(), "{:?}", entries(&share)),
            _ => assert_eq!(entries(&share), [".burrow-share"], "{case}"),
        }
        // Other users keep working.
        assert_eq!(env.put(&env.fx.bob, &p, "x.jpg").await, 201, "{case}");
        assert_eq!(env.head(&env.fx.bob, &p.hash).await, 200);
    }
}

#[tokio::test]
async fn a_share_that_is_down_never_loses_rows_and_recovers_when_it_returns() {
    let env = Env::new().await;
    let p = photo("kept");
    env.put(&env.fx.alice, &p, "kept.jpg").await;
    let marker = env.alice_share().join(".burrow-share");
    let content = std::fs::read(&marker).unwrap();
    std::fs::remove_file(&marker).unwrap();
    assert_eq!(env.head(&env.fx.alice, &p.hash).await, 503);
    assert_eq!(env.have(&env.fx.alice, &[&p.hash]).await.status, 503);
    std::fs::write(&marker, content).unwrap();
    assert_eq!(env.head(&env.fx.alice, &p.hash).await, 200);
    assert_eq!(env.rows(), 1);
}

#[tokio::test]
async fn the_server_starts_when_one_share_is_down_and_the_others_work() {
    let fx = Fixture::new(FixtureOptions::default());
    std::fs::remove_file(fx.share("alice").join(".burrow-share")).unwrap();
    std::fs::create_dir(fx.share("alice").join(".burrow-tmp")).unwrap();
    std::fs::write(fx.share("alice").join(".burrow-tmp/leftover"), b"x").unwrap();
    let server = fx.start().await;
    let env = Env { fx, server };
    assert_eq!(env.put(&env.fx.alice, &photo("x"), "x.jpg").await, 503);
    assert_eq!(env.put(&env.fx.bob, &photo("x"), "x.jpg").await, 201);
    // The unverified share was not swept either.
    assert!(env.alice_share().join(".burrow-tmp/leftover").exists());
}

#[tokio::test]
async fn a_read_only_share_gives_503_and_creates_nothing_while_others_keep_working() {
    if is_root() {
        return; // root ignores permission bits
    }
    let env = Env::new().await;
    let share = env.alice_share();
    std::fs::set_permissions(&share, std::fs::Permissions::from_mode(0o550)).unwrap();
    let status = env.put(&env.fx.alice, &photo("x"), "x.jpg").await;
    let listing = entries(&share);
    std::fs::set_permissions(&share, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(status, 503);
    assert_eq!(listing, [".burrow-share"]);
    assert_eq!(env.put(&env.fx.bob, &photo("x"), "x.jpg").await, 201);
}

#[tokio::test]
async fn a_body_that_does_not_match_its_hash_is_refused_and_cleaned_up() {
    let env = Env::new().await;
    let p = photo("real");
    let path = format!("/v1/photos/{}", p.hash);
    let headers = vec![
        ("X-Burrow-Filename".to_owned(), "x.jpg".to_owned()),
        ("X-Burrow-Taken-At".into(), TAKEN.into()),
    ];
    let response = env
        .request(
            &env.fx.alice,
            "PUT",
            path,
            headers,
            b"something else".to_vec(),
        )
        .await;
    assert_eq!(response.status, 400);
    assert!(
        tree(&env.alice_share()).is_empty(),
        "{:?}",
        tree(&env.alice_share())
    );
    assert_eq!(env.rows(), 0);
}

#[tokio::test]
async fn oversize_uploads_get_413_with_or_without_a_content_length_and_leave_nothing() {
    let env = Env::with_limits(|l| l.max_photo_bytes = 1024).await;
    let big = vec![9u8; 2048];
    let hash: String = digest::digest(&digest::SHA256, &big)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let path = format!("/v1/photos/{hash}");
    let headers = vec![
        ("X-Burrow-Filename".to_owned(), "big.jpg".to_owned()),
        ("X-Burrow-Taken-At".into(), TAKEN.into()),
    ];
    // With a Content-Length that already gives it away.
    let declared = env
        .request(
            &env.fx.alice,
            "PUT",
            path.clone(),
            headers.clone(),
            big.clone(),
        )
        .await;
    assert_eq!(declared.status, 413);
    // Chunked: no length is declared, the streamed bytes are counted.
    let config = env.fx.client_config(Some(&env.fx.alice));
    let addr = env.server.addr;
    let (path_c, headers_c, big_c) = (path.clone(), headers.clone(), big.clone());
    let chunked = blocking(move || {
        let headers: Vec<(&str, &str)> = headers_c
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let pieces: Vec<&[u8]> = big_c.chunks(512).collect();
        Client::open(addr, config)
            .send_chunked("PUT", &path_c, &headers, &pieces)
            .unwrap()
    })
    .await;
    assert_eq!(chunked.status, 413);
    assert!(
        tree(&env.alice_share()).is_empty(),
        "{:?}",
        tree(&env.alice_share())
    );
    assert_eq!(env.rows(), 0);
    // A photo exactly at the cap goes through.
    let exact = vec![3u8; 1024];
    let exact_hash: String = digest::digest(&digest::SHA256, &exact)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let ok = env
        .request(
            &env.fx.alice,
            "PUT",
            format!("/v1/photos/{exact_hash}"),
            headers,
            exact,
        )
        .await;
    assert_eq!(ok.status, 201);
}

#[tokio::test]
async fn a_photo_of_realistic_size_is_stored_with_a_length_and_chunked() {
    // Real photos are several MiB: the framework's default body limits must not apply.
    let env = Env::new().await;
    let bytes: Vec<u8> = (0..3 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let hash: String = digest::digest(&digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let path = format!("/v1/photos/{hash}");
    let headers = vec![
        ("X-Burrow-Filename".to_owned(), "big.jpg".to_owned()),
        ("X-Burrow-Taken-At".into(), TAKEN.into()),
    ];
    let sized = env
        .request(
            &env.fx.alice,
            "PUT",
            path.clone(),
            headers.clone(),
            bytes.clone(),
        )
        .await;
    assert_eq!(sized.status, 201);
    assert_eq!(
        std::fs::read(env.alice_share().join("2024/05/big.jpg")).unwrap(),
        bytes
    );

    // The same bytes for another user, sent chunked.
    let config = env.fx.client_config(Some(&env.fx.bob));
    let addr = env.server.addr;
    let sent = bytes.clone();
    let chunked = blocking(move || {
        let headers: Vec<(&str, &str)> = headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let pieces: Vec<&[u8]> = sent.chunks(64 * 1024).collect();
        Client::open(addr, config)
            .send_chunked("PUT", &path, &headers, &pieces)
            .unwrap()
    })
    .await;
    assert_eq!(chunked.status, 201);
    assert_eq!(
        std::fs::read(env.fx.share("bob").join("2024/05/big.jpg")).unwrap(),
        bytes
    );
}

#[tokio::test]
async fn have_returns_exactly_the_missing_hashes_and_enforces_its_cap() {
    let env = Env::with_limits(|l| l.max_hashes_per_have = 3).await;
    let (a, b, c) = (photo("a"), photo("b"), photo("c"));
    env.put(&env.fx.alice, &a, "a.jpg").await;
    env.put(&env.fx.alice, &c, "c.jpg").await;
    assert_eq!(env.missing(&env.fx.alice, &[]).await, Vec::<String>::new());
    assert_eq!(
        env.missing(&env.fx.alice, &[&a.hash, &b.hash, &c.hash])
            .await,
        vec![b.hash.clone()]
    );
    assert_eq!(
        env.missing(&env.fx.alice, &[&b.hash, &b.hash]).await,
        vec![b.hash.clone()]
    );
    let four = env
        .have(
            &env.fx.alice,
            &[&a.hash, &b.hash, &c.hash, &photo("d").hash],
        )
        .await;
    assert_eq!(four.status, 413);
    assert_eq!(
        env.have(&env.fx.alice, &[&a.hash, "not-a-hash"])
            .await
            .status,
        400
    );
    assert_eq!(
        env.have(&env.fx.alice, &[&a.hash.to_uppercase()])
            .await
            .status,
        400
    );
    let not_json = env
        .request(
            &env.fx.alice,
            "POST",
            "/v1/photos/have".into(),
            vec![("Content-Type".into(), "application/json".into())],
            b"{\"a\":1}".to_vec(),
        )
        .await;
    assert!((400..500).contains(&not_json.status), "{not_json:?}");
}

#[tokio::test]
async fn the_have_body_is_limited_to_what_the_cap_allows() {
    let env = Env::with_limits(|l| l.max_hashes_per_have = 2).await;
    let huge = serde_json::to_vec(&vec![photo("x").hash; 200]).unwrap();
    let response = env
        .request(
            &env.fx.alice,
            "POST",
            "/v1/photos/have".into(),
            vec![("Content-Type".into(), "application/json".into())],
            huge,
        )
        .await;
    assert_eq!(response.status, 413);
}

#[tokio::test]
async fn a_pretty_printed_have_list_at_the_cap_is_accepted() {
    // A client may indent its JSON: one hash per line with four spaces is 72 bytes a hash.
    let env = Env::new().await;
    let cap = burrow_server::config::Limits::default().max_hashes_per_have;
    let hashes: Vec<String> = (0..cap)
        .map(|i| photo(&format!("listed {i}")).hash)
        .collect();
    let body = format!(
        "[\n{}\n]",
        hashes
            .iter()
            .map(|hash| format!("    \"{hash}\""))
            .collect::<Vec<_>>()
            .join(",\n")
    );
    assert!(
        body.len() > 70 * cap + 1024,
        "the body must be bigger than the old budget"
    );
    let response = env
        .request(
            &env.fx.alice,
            "POST",
            "/v1/photos/have".into(),
            vec![("Content-Type".into(), "application/json".into())],
            body.into_bytes(),
        )
        .await;
    assert_eq!(response.status, 200, "{response:?}");
    let missing: Vec<String> = serde_json::from_str(&response.body).unwrap();
    assert_eq!(missing, hashes);
}

#[tokio::test]
async fn a_refused_have_request_comes_back_with_an_empty_body() {
    let env = Env::with_limits(|l| l.max_hashes_per_have = 2).await;
    let json = || vec![("Content-Type".to_owned(), "application/json".to_owned())];
    let huge = serde_json::to_vec(&vec![photo("x").hash; 200]).unwrap();
    for (case, headers, body, status) in [
        ("not a list", json(), b"{\"a\":1}".to_vec(), 400),
        ("broken JSON", json(), b"[\"abc".to_vec(), 400),
        ("wrong element type", json(), b"[1, 2]".to_vec(), 400),
        (
            "wrong content type",
            vec![("Content-Type".into(), "text/plain".into())],
            b"[]".to_vec(),
            400,
        ),
        ("no content type", Vec::new(), b"[]".to_vec(), 400),
        ("too big", json(), huge, 413),
    ] {
        let response = env
            .request(
                &env.fx.alice,
                "POST",
                "/v1/photos/have".into(),
                headers,
                body,
            )
            .await;
        assert_eq!(response.status, status, "{case}");
        // Nothing of the parser's message (field names, offsets, types) reaches the client.
        assert!(response.body.is_empty(), "{case}: {:?}", response.body);
    }
}

#[tokio::test]
async fn leftover_temporary_files_are_swept_when_the_server_starts() {
    let fx = Fixture::new(FixtureOptions::default());
    for user in ["alice", "bob"] {
        let tmp = fx.share(user).join(".burrow-tmp");
        std::fs::create_dir(&tmp).unwrap();
        std::fs::write(tmp.join("0123456789abcdef"), b"half an upload").unwrap();
    }
    let _server = fx.start().await;
    for user in ["alice", "bob"] {
        assert!(
            tree(&fx.share(user)).is_empty(),
            "{user}: {:?}",
            tree(&fx.share(user))
        );
    }
}

#[tokio::test]
async fn files_are_0640_and_folders_0750_whatever_the_umask() {
    // The test fixtures run the whole process with umask 077: only explicit modes can pass.
    let env = Env::new().await;
    assert_eq!(env.put(&env.fx.alice, &photo("m"), "m.jpg").await, 201);
    assert_eq!(
        env.put_with(&env.fx.alice, &photo("n"), "n.jpg", None)
            .await,
        201
    );
    let share = env.alice_share();
    assert_eq!(mode_of(&share.join("2024/05/m.jpg")), 0o640);
    assert_eq!(mode_of(&share.join("unknown-date/n.jpg")), 0o640);
    for folder in ["2024", "2024/05", "unknown-date", ".burrow-tmp"] {
        assert_eq!(mode_of(&share.join(folder)), 0o750, "{folder}");
    }
}

#[tokio::test]
async fn users_cannot_see_probe_or_overwrite_each_others_photos() {
    let env = Env::new().await;
    let (alice, bob) = (&env.fx.alice, &env.fx.bob);
    let secret = photo("alice only");
    assert_eq!(env.put(alice, &secret, "secret.jpg").await, 201);

    // Bob cannot probe it, by HEAD or by `have`.
    assert_eq!(env.head(bob, &secret.hash).await, 404);
    assert_eq!(
        env.missing(bob, &[&secret.hash]).await,
        vec![secret.hash.clone()]
    );

    // Uploading the same photo is a fresh upload into Bob's own share, not "already present".
    assert_eq!(env.put(bob, &secret, "secret.jpg").await, 201);
    assert_eq!(tree(&env.fx.share("alice")), ["2024/05/secret.jpg"]);
    assert_eq!(tree(&env.fx.share("bob")), ["2024/05/secret.jpg"]);
    assert_eq!(env.rows(), 2);

    // The same name with different content never touches the other user's file.
    let other = photo("bob's own");
    assert_eq!(env.put(bob, &other, "secret.jpg").await, 201);
    assert_eq!(
        std::fs::read(env.fx.share("alice").join("2024/05/secret.jpg")).unwrap(),
        secret.bytes
    );
    assert_eq!(
        std::fs::read(env.fx.share("bob").join("2024/05/secret.jpg")).unwrap(),
        secret.bytes
    );
    assert_eq!(
        std::fs::read(env.fx.share("bob").join("2024/05/secret (2).jpg")).unwrap(),
        other.bytes
    );
    assert_eq!(tree(&env.fx.share("alice")), ["2024/05/secret.jpg"]);
    assert_eq!(env.head(&env.fx.alice, &other.hash).await, 404);
}

#[tokio::test]
async fn nothing_in_a_request_can_address_another_users_path_or_identity() {
    let env = Env::new().await;
    let bob_secret = photo("bob secret");
    assert_eq!(env.put(&env.fx.bob, &bob_secret, "private.jpg").await, 201);
    let before = tree(&env.fx.share("bob"));

    // Malicious names that try to reach Bob's share from Alice's.
    let share_name = env.fx.share("bob").to_str().unwrap().replace('/', "%2F");
    let attempts = [
        "../bob/2024/05/private.jpg".to_owned(),
        "%2E%2E%2Fbob%2F2024%2F05%2Fprivate.jpg".to_owned(),
        "..%5Cbob%5Cprivate.jpg".to_owned(),
        share_name,
        "%2Fetc%2Fpasswd".to_owned(),
        "bob%2Fprivate.jpg".to_owned(),
    ];
    for name in &attempts {
        assert_eq!(
            env.put(&env.fx.alice, &photo("probe"), name).await,
            400,
            "{name}"
        );
    }
    // Identity headers and look-alike parameters change nothing: files land in the caller's share.
    let p = photo("alice's");
    let response = env
        .request(
            &env.fx.alice,
            "PUT",
            format!("/v1/photos/{}?user=bob&share=bob", p.hash),
            vec![
                ("X-Burrow-Filename".into(), "mine.jpg".into()),
                ("X-Burrow-Taken-At".into(), TAKEN.into()),
                ("X-Burrow-User".into(), "bob".into()),
                ("X-User".into(), "bob".into()),
                ("Authorization".into(), "Bearer bob".into()),
            ],
            p.bytes.clone(),
        )
        .await;
    assert_eq!(response.status, 201);
    assert_eq!(tree(&env.fx.share("alice")), ["2024/05/mine.jpg"]);
    assert_eq!(tree(&env.fx.share("bob")), before);
    assert_eq!(env.head(&env.fx.alice, &bob_secret.hash).await, 404);
}

#[tokio::test]
async fn photo_requests_are_refused_without_a_registered_device() {
    let env = Env::new().await;
    // The TLS layer already stops these clients; this shows the photo routes add no way around it.
    for identity in [
        &env.fx.unregistered,
        &env.fx.revoked,
        &env.fx.disabled_user,
        &env.fx.foreign,
    ] {
        let config = env.fx.client_config(Some(identity));
        let addr = env.server.addr;
        let err = blocking(move || Client::open(addr, config).expect_tls_rejection()).await;
        assert!(err.contains("alert"), "{err}");
    }
    let config = env.fx.client_config(None);
    let addr = env.server.addr;
    let err = blocking(move || Client::open(addr, config).expect_tls_rejection()).await;
    assert!(err.contains("CertificateRequired"), "{err}");
    assert_eq!(env.rows(), 0);
}

#[tokio::test]
async fn a_user_added_later_gets_an_own_share_and_isolation_holds_for_any_number_of_users() {
    let env = Env::new().await;
    let (dana_id, dana) = env.fx.add_user_with_device("dana");
    assert_ne!(dana_id, env.fx.alice_id);
    let p = photo("shared hash");
    assert_eq!(env.put(&env.fx.alice, &p, "a.jpg").await, 201);
    assert_eq!(env.put(&dana, &p, "a.jpg").await, 201);
    assert_eq!(tree(&env.fx.share("dana")), ["2024/05/a.jpg"]);
    assert_eq!(env.missing(&dana, &[&p.hash]).await, Vec::<String>::new());
}

// ---- uploads refused for lack of a slot, on one HTTP/2 connection ----
//
// A phone sends many uploads over one HTTP/2 connection, and every stream shares the
// connection's receive window (1 MB). An upload that waited for a slot without reading its
// body would use up that window and stall the uploads that are really being written, so a
// refusal must come at once.

/// A request body the test controls: `head` goes out at once, then the body waits for
/// `release` (when there is one), then `tail` goes out and the body ends.
struct GatedBody {
    head: Option<hyper::body::Bytes>,
    release: Option<tokio::sync::oneshot::Receiver<()>>,
    tail: Option<hyper::body::Bytes>,
}

impl hyper::body::Body for GatedBody {
    type Data = hyper::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use std::{future::Future, pin::Pin, task::Poll};

        if let Some(head) = self.head.take() {
            return Poll::Ready(Some(Ok(hyper::body::Frame::data(head))));
        }
        if let Some(release) = self.release.as_mut() {
            match Pin::new(release).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(_) => self.release = None,
            }
        }
        Poll::Ready(
            self.tail
                .take()
                .map(|tail| Ok(hyper::body::Frame::data(tail))),
        )
    }
}

type H2Photos = hyper::client::conn::http2::SendRequest<GatedBody>;

const THREE_MIB: usize = 3 * 1024 * 1024;

/// A synthetic photo of three MiB, larger than the connection window, different per `seed`.
fn big_photo(seed: u8) -> Photo {
    photo_of(
        (0..THREE_MIB)
            .map(|i| u8::try_from(i % 251).unwrap().wrapping_add(seed))
            .collect(),
    )
}

fn h2_put(sender: &H2Photos, photo: &Photo, body: GatedBody) -> tokio::task::JoinHandle<u16> {
    let mut sender = sender.clone();
    let request = hyper::Request::put(format!("https://localhost/v1/photos/{}", photo.hash))
        .header("x-burrow-filename", format!("{}.jpg", &photo.hash[..8]))
        .header("x-burrow-taken-at", TAKEN)
        .header("content-length", photo.bytes.len())
        .body(body)
        .unwrap();
    tokio::spawn(async move {
        sender
            .send_request(request)
            .await
            .expect("the server answers")
            .status()
            .as_u16()
    })
}

fn whole_body(photo: &Photo) -> GatedBody {
    GatedBody {
        head: Some(hyper::body::Bytes::from(photo.bytes.clone())),
        release: None,
        tail: None,
    }
}

async fn within<T>(secs: u64, what: &str, task: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(secs), task)
        .await
        .unwrap_or_else(|_| panic!("gave up waiting for: {what}"))
}

/// One upload is being written and holds the only slot the limits allow. Two more, with
/// bodies bigger than the connection window, follow on the same connection: they must be
/// refused with 503 at once, and the first must finish without a stall.
async fn extra_uploads_are_refused_at_once_on_one_connection(env: &Env) {
    let (mut sender, _connection) =
        common::h2_connect::<GatedBody>(&env.fx, env.server.addr, &env.fx.alice).await;
    let (first, second, third) = (big_photo(1), big_photo(2), big_photo(3));

    // The first upload sends two MiB and then holds back the rest, so it stays in progress.
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let (head, tail) = first.bytes.split_at(2 * 1024 * 1024);
    let first_status = h2_put(
        &sender,
        &first,
        GatedBody {
            head: Some(hyper::body::Bytes::copy_from_slice(head)),
            release: Some(release_rx),
            tail: Some(hyper::body::Bytes::copy_from_slice(tail)),
        },
    );
    // Its writer has taken its slots once its temporary file exists.
    let temp_folder = env.alice_share().join(".burrow-tmp");
    within(5, "the first upload to be written", async {
        while std::fs::read_dir(&temp_folder).map_or(true, |mut files| files.next().is_none()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    // `io_timeout_secs` is 10: waiting for a slot would show as a slow answer here.
    let started = std::time::Instant::now();
    let refused = [
        h2_put(&sender, &second, whole_body(&second)),
        h2_put(&sender, &third, whole_body(&third)),
    ];
    for task in refused {
        assert_eq!(within(4, "a refusal", task).await.unwrap(), 503);
    }
    assert!(started.elapsed() < Duration::from_secs(4));

    // The refused streams took nothing from the first upload: the rest of it goes through.
    release_tx.send(()).unwrap();
    assert_eq!(
        within(5, "the first upload", first_status).await.unwrap(),
        201
    );
    sender.ready().await.unwrap();
    assert_eq!(
        tree(&env.alice_share()),
        [format!("2024/05/{}.jpg", &first.hash[..8])]
    );
    // A refused client retries later and is then served.
    let retry = h2_put(&sender, &second, whole_body(&second));
    assert_eq!(within(5, "the retry", retry).await.unwrap(), 201);
}

#[tokio::test]
async fn uploads_over_the_users_write_cap_are_refused_at_once_without_stalling_the_active_one() {
    let env = Env::with_limits(|l| l.max_writes_per_user = 1).await;
    extra_uploads_are_refused_at_once_on_one_connection(&env).await;
}

#[tokio::test]
async fn uploads_over_the_global_write_cap_are_refused_at_once_without_stalling_the_active_one() {
    let env = Env::with_limits(|l| l.max_writes = 1).await;
    extra_uploads_are_refused_at_once_on_one_connection(&env).await;
}
