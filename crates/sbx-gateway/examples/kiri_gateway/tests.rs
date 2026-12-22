use super::*;

#[tokio::test]
async fn offline_cannot_dial_even_the_test_origin() {
    assert!(Offline.resolve("a.sbx.test", 443).await.is_err());
    assert!(Offline.connect((ORIGIN, 443).into()).await.is_err());
}
