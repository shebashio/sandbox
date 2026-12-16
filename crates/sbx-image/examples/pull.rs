//! Pulls an image and writes its flattened tar: `pull <reference> <store-dir> <out.tar>`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let store = sbx_image::Store::new(&args[2]);
    let image = store
        .pull(&args[1], sbx_image::Limits::default())
        .await
        .unwrap();
    println!(
        "{} manifest={} index={:?} layers={}",
        image.reference,
        image.manifest_digest,
        image.index_digest,
        image.layers.len()
    );
    let out = std::fs::File::create(&args[3]).unwrap();
    let stats = sbx_image::flatten(&image.layers, &[], std::io::BufWriter::new(out)).unwrap();
    println!("{stats:?}");
}
