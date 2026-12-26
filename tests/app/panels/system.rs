use super::*;

fn mount(path: &str, used: u64) -> Mount {
    Mount {
        fs: "/dev/x".into(),
        mount: path.into(),
        size: 100,
        used,
        avail: 100 - used,
    }
}

#[test]
fn header_shows_root_until_a_mount_fills_up() {
    let name = |m: &[Mount]| header_mount(m).map(|m| m.mount.clone());
    assert_eq!(name(&[]), None);
    assert_eq!(name(&[mount("C:/", 10)]).as_deref(), Some("C:/"));
    let ok = [mount("/boot", 60), mount("/", 20)];
    assert_eq!(name(&ok).as_deref(), Some("/"));
    let full = [mount("/", 82), mount("/var", 95), mount("/boot", 60)];
    assert_eq!(name(&full).as_deref(), Some("/var"));
}
