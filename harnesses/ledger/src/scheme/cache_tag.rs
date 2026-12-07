//! The device authenticates a lower tree's root in the context of one key and address.
use blake2::{digest::Mac, Blake2sMac256};

pub(super) fn cache_tag(
    secret: &[u8; 32],
    public_key: &[u8; 40],
    layer: u8,
    tree: u32,
    root: &[u8; 20],
) -> Blake2sMac256 {
    let mut mac = Blake2sMac256::new_from_slice(secret).unwrap();
    mac.update(b"ZPQ-B2SB-160/cache-root/v1");
    mac.update(public_key);
    mac.update(&[layer]);
    mac.update(&tree.to_be_bytes());
    mac.update(root);
    mac
}
