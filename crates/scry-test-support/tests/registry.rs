use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::{FixtureImage, sha256_digest, value};

#[tokio::test]
async fn seed_and_pull_manifest_blob_and_tags() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"hello", false);
    reg.state.seed(&image, "demo", "latest");
    let client = reqwest::Client::new();

    let resp = client
        .get(format!("{}/v2/demo/tags/list", reg.base_url))
        .send()
        .await
        .expect("tags request");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(body["name"], "demo");
    assert!(
        body["tags"]
            .as_array()
            .expect("tags")
            .iter()
            .any(|t| t == "latest")
    );

    let resp = client
        .get(format!("{}/v2/demo/manifests/latest", reg.base_url))
        .send()
        .await
        .expect("manifest request");
    assert_eq!(resp.status(), 200);
    let bytes = resp.bytes().await.expect("manifest bytes");
    assert_eq!(&bytes[..], &image.manifest[..]);
    assert_eq!(sha256_digest(&bytes), image.manifest_digest);

    let layer_digest = &image.layers[0].0;
    let resp = client
        .get(format!("{}/v2/demo/blobs/{layer_digest}", reg.base_url))
        .send()
        .await
        .expect("blob request");
    assert_eq!(resp.status(), 200);
    let bytes = resp.bytes().await.expect("blob bytes");
    assert_eq!(&bytes[..], &image.layers[0].1[..]);
}

#[tokio::test]
async fn basic_auth_challenge() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let image = FixtureImage::single("latest", b"hello", true);
    reg.state.seed(&image, "demo", "latest");
    let client = reqwest::Client::new();

    let resp = client
        .get(format!("{}/v2/", reg.base_url))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), 401);
    assert!(resp.headers().contains_key("www-authenticate"));

    let resp = client
        .get(format!("{}/v2/", reg.base_url))
        .basic_auth("alice", Some("secret"))
        .send()
        .await
        .expect("authed request");
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn push_upload_and_manifest() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("pushed", b"payload", true);
    let client = reqwest::Client::new();
    for (digest, bytes, _) in &image.layers {
        let resp = client
            .post(format!("{}/v2/demo/blobs/uploads/", reg.base_url))
            .send()
            .await
            .expect("start upload");
        assert_eq!(resp.status(), 202);
        let location = resp
            .headers()
            .get("location")
            .expect("location")
            .to_str()
            .expect("ascii")
            .to_string();
        let put = client
            .put(format!("{}{}?digest={}", reg.base_url, location, digest))
            .body(bytes.clone())
            .send()
            .await
            .expect("finish upload");
        let status = put.status();
        let text = put.text().await.unwrap_or_default();
        assert_eq!(status, 201, "body={text}");
        assert!(reg.state.blob(digest).is_some());
    }
    let resp = client
        .put(format!("{}/v2/demo/manifests/pushed", reg.base_url))
        .header("content-type", &image.manifest_media_type)
        .body(image.manifest.clone())
        .send()
        .await
        .expect("put manifest");
    assert_eq!(resp.status(), 201);
    let (_, stored) = reg.state.manifest("demo", "pushed").expect("stored");
    assert_eq!(stored, image.manifest);
    let parsed = value(&stored);
    assert_eq!(parsed["schemaVersion"], 2);
}
