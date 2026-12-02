//! SSHSIG interoperability with OpenSSH: signatures Lode makes verify with
//! `ssh-keygen -Y verify`, and signatures `ssh-keygen -Y sign` makes verify
//! with Lode, both ways rejecting a changed message. Skipped (with a note)
//! when `ssh-keygen` is not installed.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use lode::sshsig::{parse, root_hash_message, sign, NAMESPACE};

fn ssh_keygen() -> bool {
    Command::new("ssh-keygen").arg("-?").stderr(Stdio::null()).stdout(Stdio::null()).status().is_ok()
}

fn keygen_verify(dir: &Path, sig: &Path, message: &[u8]) -> bool {
    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(dir.join("allowed_signers"))
        .args(["-I", "lode-test", "-n", NAMESPACE, "-s"])
        .arg(sig)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(message).unwrap();
    child.wait().unwrap().success()
}

#[test]
fn openssh_interop() {
    if !ssh_keygen() {
        eprintln!("ssh-keygen not installed; skipped");
        return;
    }
    let dir = lode::tmp::tempdir().unwrap();
    let key = dir.path().join("id");
    for (pass, protected) in [("", false), ("passphrase", true)] {
        let _ = fs::remove_file(&key);
        let _ = fs::remove_file(dir.path().join("id.pub"));
        assert!(Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-C", "lode-test", "-N", pass, "-f"])
            .arg(&key)
            .status()
            .unwrap()
            .success());
        let publine = fs::read_to_string(dir.path().join("id.pub")).unwrap();
        fs::write(dir.path().join("allowed_signers"), format!("lode-test {publine}")).unwrap();
        let text = fs::read_to_string(&key).unwrap();
        let (seed, pk) = lode::ssh::parse_private_ed25519(&text, protected.then_some(pass.as_bytes())).unwrap();
        assert_eq!(lode::ssh::parse_public(&publine).unwrap().ed25519, pk);
        let message = root_hash_message(&[0x5A; 32]);

        // Lode signs, OpenSSH verifies.
        let ours = dir.path().join("ours.sig");
        fs::write(&ours, sign(&seed, NAMESPACE, &message)).unwrap();
        assert!(keygen_verify(dir.path(), &ours, &message), "ssh-keygen rejected Lode's signature");
        assert!(!keygen_verify(dir.path(), &ours, b"something else\n"));

        // OpenSSH signs, Lode verifies.
        let msg_file = dir.path().join("message");
        fs::write(&msg_file, &message).unwrap();
        let _ = fs::remove_file(dir.path().join("message.sig"));
        let mut cmd = Command::new("ssh-keygen");
        cmd.args(["-q", "-Y", "sign", "-n", NAMESPACE, "-f"]).arg(&key).arg(&msg_file);
        if protected {
            // ssh-keygen reads the passphrase from the terminal; use an
            // unprotected copy of the key for this direction instead.
            let plain = dir.path().join("plain");
            fs::copy(&key, &plain).unwrap();
            let ok = Command::new("ssh-keygen")
                .args(["-q", "-p", "-P", pass, "-N", "", "-f"])
                .arg(&plain)
                .status()
                .unwrap()
                .success();
            assert!(ok);
            cmd = Command::new("ssh-keygen");
            cmd.args(["-q", "-Y", "sign", "-n", NAMESPACE, "-f"]).arg(&plain).arg(&msg_file);
        }
        assert!(cmd.stdin(Stdio::null()).status().unwrap().success());
        let theirs = parse(&fs::read_to_string(dir.path().join("message.sig")).unwrap()).unwrap();
        theirs.verify(&pk, NAMESPACE, &message).expect("Lode rejected ssh-keygen's signature");
        assert!(theirs.verify(&pk, NAMESPACE, b"something else\n").is_err());
    }
}
