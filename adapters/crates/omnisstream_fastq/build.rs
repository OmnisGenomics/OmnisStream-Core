fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    std::env::set_var("PROTOC", protoc);

    let proto_root =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto_vendor");

    let proto = proto_root.join("omnisstream/v1/manifest.proto");

    println!("cargo:rerun-if-changed={}", proto.display());

    let mut cfg = prost_build::Config::new();
    cfg.btree_map([
        ".omnisstream.v1.PartMeta.tags",
        ".omnisstream.v1.PartMeta.extensions",
        ".omnisstream.v1.ObjectManifest.tags",
        ".omnisstream.v1.ObjectManifest.extensions",
        ".omnisstream.v1.UploadSession.tags",
        ".omnisstream.v1.UploadSession.extensions",
    ]);

    cfg.compile_protos(&[proto], &[proto_root])?;
    Ok(())
}
