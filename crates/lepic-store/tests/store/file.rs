// SPDX-License-Identifier: Apache-2.0
//! The owner-only file writes.

use lepic_store::file::check_replaceable;

#[test]
fn a_check_leaves_the_folder_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let left = dir.path().join("secret.tmp");
    std::fs::write(&left, b"left").unwrap();
    check_replaceable(&dir.path().join("secret")).unwrap();
    assert_eq!(std::fs::read(&left).unwrap(), b"left");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}
