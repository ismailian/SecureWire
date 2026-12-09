use super::*;

#[test]
fn base64_matches_the_standard() {
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(b"fo"), "Zm8=");
    assert_eq!(base64(b"foo"), "Zm9v");
    assert_eq!(base64(b"foobar"), "Zm9vYmFy");
}

#[test]
fn bootstrap_is_shell_neutral() {
    let c = launch_collector((2, 10, 60), true);
    assert!(c.starts_with(
        "powershell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "
    ));
    // Nothing cmd.exe, PowerShell or a POSIX shell would interpret, and well under cmd's limit.
    let b64 = c.rsplit(' ').next().unwrap();
    assert!(
        b64.bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"+/=".contains(&x))
    );
    assert!(c.len() < 2000, "{}", c.len());
}

#[test]
fn scripts_are_what_the_bootstrap_expects() {
    for (name, s) in [
        ("probe", PROBE),
        ("collector", COLLECTOR),
        ("logs", LOGS),
        ("list", LIST),
        ("ls", LS),
    ] {
        // The first line read up to the marker must not be the marker itself.
        assert!(
            !s.lines().any(|l| l.trim_end() == END),
            "{name} contains the end marker"
        );
        assert!(
            s.contains("param($In"),
            "{name} takes the stdin reader first"
        );
        // Nothing is ever compiled (Add-Type -TypeDefinition writes temp files) or written.
        for banned in [
            "-TypeDefinition",
            "Out-File",
            "Set-Content",
            "New-TemporaryFile",
            "[IO.File]::Write",
        ] {
            assert!(!s.contains(banned), "{name} uses {banned}");
        }
    }
    assert!(stdin("x\r\n").ends_with("x\n#SW-END\n"));
}
